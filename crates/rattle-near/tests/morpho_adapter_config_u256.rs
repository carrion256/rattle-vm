//! Full-width `U256` lowered MIR/`.rvm` Morpho Vault V2 adapter-configuration
//! integration test (`rattle_morpho_v2::adapter`).
//!
//! # What this test exercises
//!
//! - Constructs a deterministic MIR program (`rattle_mir_lower::mir`) lowering
//!   the full `rattle_morpho_v2::adapter` configuration kernel over the exact
//!   `rattle-morpho-v2` storage keys (`storage_codec::{scalar_key, map_key, array_key}`)
//!   and value encodings:
//!   - `adapter::adapters_len` (`scalar_key("adapter", "adapters_len")`, 8B LE `u64`)
//!   - `adapter::adapters[i]` (`array_key("adapter", "adapters", i)`, 20B `Address`)
//!   - `adapter::is_adapter[a]` (`map_key("adapter", "is_adapter", &a)`, 1B bool)
//!   - `adapter::adapter_registry` (`scalar_key("adapter", "adapter_registry")`, 20B `Address`)
//!   - `adapter::force_deallocate_penalty[a]` (`map_key("adapter", "force_deallocate_penalty", &a)`, 32B BE `U256`)
//!   - `adapter::liquidity_adapter` (`scalar_key("adapter", "liquidity_adapter")`, 20B `Address`)
//!   - `adapter::liquidity_data` (`scalar_key("adapter", "liquidity_data")`, raw bytes `<= MAX_ACTION_BYTES`)
//! - Lowers all 13 `rattle_morpho_v2::adapter` entrypoints into one validated `.rvm`
//!   container with direct host-ABI syscalls (`STORAGE_READ` ID 3, `STORAGE_WRITE` ID 4,
//!   `EMIT_LOG` ID 6 via `report`, `STORAGE_REMOVE` ID 7 via `rattle_storage_remove`)
//!   and zero bytecode patching, validated via both `vm_interp::validate_bytecode` and
//!   `vm_interp::validate_bytecode_manifest_free`.
//! - Executes every guest path through `vm_interp::Interpreter` + `NearHost` +
//!   staged `HostAdapterConfigPorts` + `GasMeter`, comparing exact post-storage,
//!   return values, and error boundaries against `rattle_morpho_v2::adapter` as
//!   the independent Rust reference oracle (never calling native `adapter::*` on
//!   the VM execution path).
//! - Proves atomic rollback of both VM storage and staged host port state on VM
//!   traps, out-of-gas boundaries, host port failures, and storage commit failures.
//! - Measures and pins deterministic cold vs warm `gas-v1` consumption via
//!   `GasMeter`, verifying `warm < cold` and exact analytical `gas-v1` storage
//!   read deltas.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition, UnaryOp,
};
use rattle_morpho_v2::adapter::{self, MAX_FORCE_DEALLOCATE_PENALTY};
use rattle_morpho_v2::mock_adapter::MockAdapterRegistry;
use rattle_morpho_v2::ports::AdapterRegistryPort;
use rattle_morpho_v2::storage_codec::{
    array_key, map_key, scalar_key, MemoryStorage, VaultStorage,
};
use rattle_morpho_v2::types::{Address, VaultError, MAX_ACTION_BYTES, MAX_ADAPTERS};
use rattle_morpho_v2::u256::U256;
use rattle_near::abi_wire::{
    canonical_bytecode_hash, copy_return_bytes_from_guest, resolve_export_selector,
};
use rattle_near::near_host::{encode_log_frame, NearHost, NearHostBackend};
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

const INITIAL_NOW: u64 = 1_700_000_000;
const VM_GAS_BUDGET: Gas = 6_000_000;

const ZERO_ADDR: Address = [0u8; 20];
const REGISTRY_ADDR: Address = [0xEE; 20];

// Test-only storage prefix for the lowered MIR adapter-registry port mirror.
// Disjoint from Morpho's `b"mv2\x01"` namespace so vault state compares
// byte-for-byte against `rattle_morpho_v2`'s `MemoryStorage`.
const MOCK_REG_PREFIX: &[u8] = b"mreg\x01";

// Canonical log op tags emitted by mutating entrypoints via `report` (`EMIT_LOG`).
const LOG_OP_ADD_ADAPTER: u8 = 0x01;
const LOG_OP_REMOVE_ADAPTER: u8 = 0x02;
const LOG_OP_SET_REGISTRY: u8 = 0x03;
const LOG_OP_SET_PENALTY: u8 = 0x04;
const LOG_OP_SET_LIQUIDITY: u8 = 0x05;

// Exported function indices (ordered matching `MirProgram::roots`).
const FN_ADAPTERS_LEN_IDX: u32 = 0;
const FN_ADAPTER_AT_IDX: u32 = 1;
const FN_IS_ADAPTER_IDX: u32 = 2;
const FN_ADD_ADAPTER_IDX: u32 = 3;
const FN_REMOVE_ADAPTER_IDX: u32 = 4;
const FN_ADAPTER_REGISTRY_IDX: u32 = 5;
const FN_SET_ADAPTER_REGISTRY_IDX: u32 = 6;
const FN_REQUIRE_ADAPTER_IN_REGISTRY_IDX: u32 = 7;
const FN_FORCE_DEALLOCATE_PENALTY_IDX: u32 = 8;
const FN_SET_FORCE_DEALLOCATE_PENALTY_IDX: u32 = 9;
const FN_LIQUIDITY_ADAPTER_IDX: u32 = 10;
const FN_LIQUIDITY_DATA_IDX: u32 = 11;
const FN_SET_LIQUIDITY_ADAPTER_AND_DATA_IDX: u32 = 12;

// Export selectors (`EXPORTS` table).
const SEL_ADAPTERS_LEN: u32 = 0x2020;
const SEL_ADAPTER_AT: u32 = 0x2021;
const SEL_IS_ADAPTER: u32 = 0x2022;
const SEL_ADD_ADAPTER: u32 = 0x2023;
const SEL_REMOVE_ADAPTER: u32 = 0x2024;
const SEL_ADAPTER_REGISTRY: u32 = 0x2025;
const SEL_SET_ADAPTER_REGISTRY: u32 = 0x2026;
const SEL_REQUIRE_ADAPTER_IN_REGISTRY: u32 = 0x2027;
const SEL_FORCE_DEALLOCATE_PENALTY: u32 = 0x2028;
const SEL_SET_FORCE_DEALLOCATE_PENALTY: u32 = 0x2029;
const SEL_LIQUIDITY_ADAPTER: u32 = 0x202A;
const SEL_LIQUIDITY_DATA: u32 = 0x202B;
const SEL_SET_LIQUIDITY_ADAPTER_AND_DATA: u32 = 0x202C;

// MIR function IDs.
const ID_FN_ADAPTERS_LEN: u64 = 1;
const ID_FN_ADAPTER_AT: u64 = 2;
const ID_FN_IS_ADAPTER: u64 = 3;
const ID_FN_ADD_ADAPTER: u64 = 4;
const ID_FN_REMOVE_ADAPTER: u64 = 5;
const ID_FN_ADAPTER_REGISTRY: u64 = 6;
const ID_FN_SET_ADAPTER_REGISTRY: u64 = 7;
const ID_FN_REQUIRE_ADAPTER_IN_REGISTRY: u64 = 8;
const ID_FN_FORCE_DEALLOCATE_PENALTY: u64 = 9;
const ID_FN_SET_FORCE_DEALLOCATE_PENALTY: u64 = 10;
const ID_FN_LIQUIDITY_ADAPTER: u64 = 11;
const ID_FN_LIQUIDITY_DATA: u64 = 12;
const ID_FN_SET_LIQUIDITY_ADAPTER_AND_DATA: u64 = 13;

const ID_FN_COPY_BYTES: u64 = 20;
const ID_FN_ZERO_BYTES: u64 = 21;
const ID_FN_ADDR20_EQ: u64 = 22;
const ID_FN_BUILD_ARRAY_KEY: u64 = 23;
const ID_FN_SWAP_U256: u64 = 24;
const ID_FN_U256_LT: u64 = 25;
const ID_FN_READ_U64: u64 = 26;
const ID_FN_WRITE_U64: u64 = 27;
const ID_FN_READ_BOOL: u64 = 28;
const ID_FN_WRITE_BOOL: u64 = 29;
const ID_FN_READ_ADDR20: u64 = 30;
const ID_FN_REGISTRY_CHECK: u64 = 31;

// MIR type IDs.
const ID_TYPE_U256_SLOT: u64 = 100;
const ID_TYPE_ADDR20: u64 = 101;
const ID_TYPE_KEY_BUF: u64 = 102;

const ID_TYPE_STATIC_ADAPTERS_LEN_KEY: u64 = 110;
const ID_TYPE_STATIC_ADAPTERS_ARR_PFX: u64 = 111;
const ID_TYPE_STATIC_IS_ADAPTER_PFX: u64 = 112;
const ID_TYPE_STATIC_REGISTRY_KEY: u64 = 113;
const ID_TYPE_STATIC_PENALTY_PFX: u64 = 114;
const ID_TYPE_STATIC_LIQ_ADAPTER_KEY: u64 = 115;
const ID_TYPE_STATIC_LIQ_DATA_KEY: u64 = 116;
const ID_TYPE_STATIC_MREG_PFX: u64 = 117;

// MIR static IDs.
const ID_STATIC_ADAPTERS_LEN_KEY: u64 = 210;
const ID_STATIC_ADAPTERS_ARR_PFX: u64 = 211;
const ID_STATIC_IS_ADAPTER_PFX: u64 = 212;
const ID_STATIC_REGISTRY_KEY: u64 = 213;
const ID_STATIC_PENALTY_PFX: u64 = 214;
const ID_STATIC_LIQ_ADAPTER_KEY: u64 = 215;
const ID_STATIC_LIQ_DATA_KEY: u64 = 216;
const ID_STATIC_MREG_PFX: u64 = 217;

// `MAX_FORCE_DEALLOCATE_PENALTY` = `0.02e18` (LSW of 256-bit constant `[0, 0, 0, 2e16]`).
const MAX_PENALTY_U64: u64 = 20_000_000_000_000_000;

// Exact deterministic `.rvm` size and `gas-v1` measurements for this lowered
// full-width U256 Morpho adapter-configuration slice (25 functions, 13 exports,
// 8 statics; direct SYSCALL 3/4/6/7 bindings with zero bytecode patching).
const PINNED_RVM_BYTES: usize = 15_992;
const PINNED_CODE_BYTES: usize = 7_955;
const PINNED_ADD_COLD_GAS: Gas = 275_862;
const PINNED_ADD_WARM_GAS: Gas = 227_458;
const PINNED_ADD_DELTA_GAS: Gas = 48_404;
const PINNED_REMOVE_COLD_GAS: Gas = 447_899;
const PINNED_REMOVE_WARM_GAS: Gas = 326_883;
const PINNED_REMOVE_DELTA_GAS: Gas = 121_016;
const PINNED_REQUIRE_REG_COLD_GAS: Gas = 156_609;
const PINNED_REQUIRE_REG_WARM_GAS: Gas = 83_997;
const PINNED_REQUIRE_REG_DELTA_GAS: Gas = 72_612;
const PINNED_PENALTY_GET_COLD_GAS: Gas = 67_015;
const PINNED_PENALTY_GET_WARM_GAS: Gas = 42_807;
const PINNED_PENALTY_GET_DELTA_GAS: Gas = 24_208;
const PINNED_LIQ_DATA_COLD_GAS: Gas = 57_515;
const PINNED_LIQ_DATA_WARM_GAS: Gas = 33_059;
const PINNED_LIQ_DATA_DELTA_GAS: Gas = 24_456;
const PINNED_SET_REG_GAS: Gas = 74_283;
const PINNED_SET_PENALTY_GAS: Gas = 94_754;
const PINNED_SET_LIQ_EMPTY_GAS: Gas = 123_683;
const PINNED_SET_LIQ_MAX_GAS: Gas = 124_195;

/// Construct a deterministic 20-byte test address from a tag byte.
const fn addr(tag: u8) -> Address {
    let mut out = [0u8; 20];
    out[19] = tag;
    out
}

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

// ============================================================================
// Deterministic NEAR backend, namespaced KV view, and staged host ports
// ============================================================================

#[derive(Default, Clone, PartialEq, Eq, Debug)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    logs: Vec<Vec<u8>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
    registry_reads: u32,
    fail_storage_writes: bool,
    fail_storage_removes: bool,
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
        let mut state = self.kv.borrow_mut();
        // Guest keys are `0x01 || program_id[32] || guest_key[...]`.
        if key.len() > 33 && key[33..].starts_with(MOCK_REG_PREFIX) {
            state.registry_reads += 1;
        }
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
        let mut state = self.kv.borrow_mut();
        if state.fail_storage_removes {
            return Err(ErrorCode::StorageFault);
        }
        state.entries.remove(key);
        Ok(())
    }

    fn context(&mut self, _mask: u64) -> Result<ReadContextV1, ErrorCode> {
        Ok(ReadContextV1 {
            version: READ_CONTEXT_VERSION_V1,
            predecessor_account_id: AccountIdV1::from_bytes(b"curator.near").expect("curator"),
            signer_account_id: AccountIdV1::from_bytes(b"curator.near").expect("signer"),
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

/// Host-side staged port bundle mirroring the external adapter registry port
/// (`MockAdapterRegistry`) and committed adapter-configuration host hooks.
/// Any VM trap, host port failure, or storage commit failure rolls this state
/// back atomically alongside VM storage.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
struct HostAdapterConfigPorts {
    registry: MockAdapterRegistry,
    configured_registry: Address,
    committed_ops: Vec<(u8, Address)>,
    fail_port_commit: bool,
}

impl HostAdapterConfigPorts {
    fn new() -> Self {
        Self::default()
    }

    fn set_registry_member<S: VaultStorage>(
        &mut self,
        vm_storage: &mut S,
        registry_addr: Address,
        adapter_addr: Address,
        registered: bool,
    ) {
        self.registry.set_registered(adapter_addr, registered);
        let key = mock_registry_key(registry_addr, adapter_addr);
        if registered {
            vm_storage.put(&key, &[1]);
        } else {
            vm_storage.del(&key);
        }
    }

    fn apply_staged_op(&mut self, op_tag: u8, addr_arg: Address) -> Result<(), ErrorCode> {
        if self.fail_port_commit {
            return Err(ErrorCode::HostError);
        }
        if op_tag == LOG_OP_SET_REGISTRY {
            self.configured_registry = addr_arg;
        }
        self.committed_ops.push((op_tag, addr_arg));
        Ok(())
    }
}

// ============================================================================
// Key/wire helpers
// ============================================================================

fn mock_registry_key(registry: Address, adapter_addr: Address) -> Vec<u8> {
    let mut k = Vec::with_capacity(MOCK_REG_PREFIX.len() + 40);
    k.extend_from_slice(MOCK_REG_PREFIX);
    k.extend_from_slice(&registry);
    k.extend_from_slice(&adapter_addr);
    k
}

/// Exact `storage_codec::map_key` prefix before the fixed-size key payload.
fn map_key_prefix(module: &str, name: &str, key_len: usize) -> Vec<u8> {
    let dummy = vec![0xA5u8; key_len];
    let full = map_key(module, name, &dummy);
    let prefix_len = full.len() - key_len;
    assert_eq!(&full[prefix_len..], dummy.as_slice());
    full[..prefix_len].to_vec()
}

/// Exact `storage_codec::array_key` prefix before the 8-byte BE index suffix.
fn array_key_prefix(module: &str, name: &str) -> Vec<u8> {
    let sample_idx: u64 = 0x0102_0304_0506_0708;
    let full = array_key(module, name, sample_idx);
    let prefix_len = full.len() - 8;
    assert_eq!(&full[prefix_len..], &sample_idx.to_be_bytes());
    full[..prefix_len].to_vec()
}

fn encode_penalty_input(adapter_addr: Address, penalty: U256) -> [u8; 52] {
    let mut buf = [0u8; 52];
    buf[0..20].copy_from_slice(&adapter_addr);
    buf[20..52].copy_from_slice(&penalty.to_be_bytes());
    buf
}

fn encode_liquidity_input(adapter_addr: Address, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(20 + data.len());
    buf.extend_from_slice(&adapter_addr);
    buf.extend_from_slice(data);
    buf
}

fn expected_add_remove_log(op_tag: u8, adapter_addr: Address, new_len: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(29);
    payload.push(op_tag);
    payload.extend_from_slice(&adapter_addr);
    payload.extend_from_slice(&new_len.to_le_bytes());
    encode_log_frame(&[], &payload)
}

fn expected_set_registry_log(registry_addr: Address) -> Vec<u8> {
    let mut payload = Vec::with_capacity(21);
    payload.push(LOG_OP_SET_REGISTRY);
    payload.extend_from_slice(&registry_addr);
    encode_log_frame(&[], &payload)
}

fn expected_set_penalty_log(adapter_addr: Address, penalty: U256) -> Vec<u8> {
    let mut payload = Vec::with_capacity(53);
    payload.push(LOG_OP_SET_PENALTY);
    payload.extend_from_slice(&adapter_addr);
    payload.extend_from_slice(&penalty.to_be_bytes());
    encode_log_frame(&[], &payload)
}

fn expected_set_liquidity_log(adapter_addr: Address, data_len: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(25);
    payload.push(LOG_OP_SET_LIQUIDITY);
    payload.extend_from_slice(&adapter_addr);
    payload.extend_from_slice(&data_len.to_le_bytes());
    encode_log_frame(&[], &payload)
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

fn place_scalar(ptr_local: u32, ty: Ty) -> Place {
    Place {
        pointer: Operand::Copy(ptr_local),
        ty,
        projections: Vec::new(),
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

fn return_fixed_desc_stmts(
    ptr_local: u32,
    len: u64,
    ptr64_local: u32,
    out_local: u32,
) -> Vec<Statement> {
    let mut out = vec![Statement::Assign(
        ptr64_local,
        Rvalue::Cast(
            Ty::Int(IntTy::U32),
            Ty::Int(IntTy::U64),
            Operand::Copy(ptr_local),
        ),
    )];
    if len == 0 {
        out.push(Statement::Return(Operand::Copy(ptr64_local)));
    } else {
        out.push(Statement::Assign(
            out_local,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(ptr64_local),
                Operand::Constant(Ty::Int(IntTy::U64), len << 32),
            ),
        ));
        out.push(Statement::Return(Operand::Copy(out_local)));
    }
    out
}

// ============================================================================
// Lowered MIR helpers
// ============================================================================

/// `fn h_copy_bytes(src: RawPointer, dst: RawPointer, len: u32) -> ()`
fn build_copy_bytes_helper() -> Function {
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

/// `fn h_zero_bytes(dst: RawPointer, len: u32) -> ()`
fn build_zero_bytes_helper() -> Function {
    let body = vec![
        Statement::Assign(
            2,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(2),
                    Operand::Copy(1),
                ),
            ),
            Statement::Cond(Operand::Copy(3), vec![Statement::Exit(1)], Vec::new()),
            Statement::Store(
                place_u8_at(0, Operand::Copy(2)),
                Operand::Constant(Ty::Int(IntTy::U8), 0),
            ),
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
        ])]),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    Function {
        id: ID_FN_ZERO_BYTES,
        name: "h_zero_bytes".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32)],
        result: Ty::Unit,
        variables: vec![Ty::Int(IntTy::U32), Ty::Bool],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_addr20_eq(a: RawPointer, b: RawPointer) -> bool`
fn build_addr20_eq_helper() -> Function {
    let body = vec![
        Statement::Assign(
            2,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ),
            ),
            Statement::Cond(Operand::Copy(3), vec![Statement::Exit(1)], Vec::new()),
            Statement::Assign(4, Rvalue::Load(place_u8_at(0, Operand::Copy(2)))),
            Statement::Assign(5, Rvalue::Load(place_u8_at(1, Operand::Copy(2)))),
            Statement::Assign(
                3,
                Rvalue::Binary(
                    BinaryOp::Ne,
                    Ty::Int(IntTy::U8),
                    Operand::Copy(4),
                    Operand::Copy(5),
                ),
            ),
            Statement::Cond(
                Operand::Copy(3),
                vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
                Vec::new(),
            ),
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(2),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
        ])]),
        Statement::Return(Operand::Constant(Ty::Bool, 1)),
    ];
    Function {
        id: ID_FN_ADDR20_EQ,
        name: "h_addr20_eq".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::RawPointer, Ty::RawPointer],
        result: Ty::Bool,
        variables: vec![
            Ty::Int(IntTy::U32),
            Ty::Bool,
            Ty::Int(IntTy::U8),
            Ty::Int(IntTy::U8),
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_build_array_key(index: u64, key_buf: RawPointer) -> ()`
/// Encodes `array_key("adapter", "adapters", index) = prefix[28] || index.to_be_bytes()[8]`.
fn build_array_key_helper(arr_pfx_len: u64) -> Function {
    // Params: 0 = index (u64), 1 = key_buf (RawPointer)
    // Vars: 2 = tmp_pfx, 3 = tmp_dst, 4 = be_idx (u64), 5 = idx_buf (RawPointer), 6 = unit
    let body = vec![
        Statement::Assign(2, Rvalue::StaticPointer(ID_STATIC_ADAPTERS_ARR_PFX)),
        call_fn(
            6,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(2),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), arr_pfx_len),
            ],
        ),
        Statement::Assign(
            4,
            Rvalue::Unary(UnaryOp::SwapBytes, Ty::Int(IntTy::U64), Operand::Copy(0)),
        ),
        Statement::WithStorage(
            5,
            Ty::Int(IntTy::U64),
            vec![
                Statement::Store(place_scalar(5, Ty::Int(IntTy::U64)), Operand::Copy(4)),
                Statement::Assign(
                    3,
                    Rvalue::AddressOf(place_u8_at(
                        1,
                        Operand::Constant(Ty::Int(IntTy::U32), arr_pfx_len),
                    )),
                ),
                call_fn(
                    6,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(5),
                        Operand::Copy(3),
                        Operand::Constant(Ty::Int(IntTy::U32), 8),
                    ],
                ),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    Function {
        id: ID_FN_BUILD_ARRAY_KEY,
        name: "h_build_array_key".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U64), Ty::RawPointer],
        result: Ty::Unit,
        variables: vec![
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::RawPointer,
            Ty::Unit,
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_swap_u256(src: RawPointer, dst: RawPointer) -> ()`
/// Converts 4 x `u64` words between 32-byte BE and native 4-limb `[limb0..limb3]`.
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

/// `fn h_read_u64(key: RawPointer, key_len: u32, strict: u32) -> u64`
/// Absent -> `0`. Corrupt length: `strict != 0` aborts (`StorageFailure`), else returns `0`.
fn build_read_u64_helper() -> Function {
    // Params: 0 = key, 1 = key_len, 2 = strict
    // Vars: 3 = buf, 4 = desc (u64), 5 = cond (bool), 6 = is_strict (bool), 7 = val (u64)
    let body = vec![
        Statement::WithStorage(
            3,
            Ty::Int(IntTy::U64),
            vec![
                Statement::Assign(
                    4,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(3),
                            Operand::Constant(Ty::Int(IntTy::U32), 8),
                        ],
                    ),
                ),
                Statement::Assign(
                    5,
                    Rvalue::Binary(
                        BinaryOp::Eq,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(4),
                        Operand::Constant(Ty::Int(IntTy::U64), 0),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(5),
                    vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0))],
                    Vec::new(),
                ),
                Statement::Assign(
                    5,
                    Rvalue::Binary(
                        BinaryOp::Ne,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(4),
                        Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 8),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(5),
                    vec![
                        Statement::Assign(
                            6,
                            Rvalue::Binary(
                                BinaryOp::Ne,
                                Ty::Int(IntTy::U32),
                                Operand::Copy(2),
                                Operand::Constant(Ty::Int(IntTy::U32), 0),
                            ),
                        ),
                        abort_if(6),
                        Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0)),
                    ],
                    Vec::new(),
                ),
                Statement::Assign(7, Rvalue::Load(place_scalar(3, Ty::Int(IntTy::U64)))),
                Statement::Return(Operand::Copy(7)),
            ],
        ),
        Statement::Unreachable,
    ];
    Function {
        id: ID_FN_READ_U64,
        name: "h_read_u64".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::Bool,
            Ty::Bool,
            Ty::Int(IntTy::U64),
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_write_u64(key: RawPointer, key_len: u32, val: u64) -> ()`
fn build_write_u64_helper() -> Function {
    let body = vec![
        Statement::WithStorage(
            3,
            Ty::Int(IntTy::U64),
            vec![
                Statement::Store(place_scalar(3, Ty::Int(IntTy::U64)), Operand::Copy(2)),
                Statement::Assign(
                    4,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(3),
                            Operand::Constant(Ty::Int(IntTy::U32), 8),
                        ],
                    ),
                ),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    Function {
        id: ID_FN_WRITE_U64,
        name: "h_write_u64".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::Int(IntTy::U64)],
        result: Ty::Unit,
        variables: vec![Ty::RawPointer, Ty::Int(IntTy::U64)],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_read_bool(key: RawPointer, key_len: u32, strict: u32) -> bool`
fn build_read_bool_helper() -> Function {
    // Params: 0 = key, 1 = key_len, 2 = strict
    // Vars: 3 = buf, 4 = desc (u64), 5 = cond (bool), 6 = is_strict (bool), 7 = byte (u8)
    let body = vec![
        Statement::WithStorage(
            3,
            Ty::Int(IntTy::U8),
            vec![
                Statement::Assign(
                    4,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(3),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
                        ],
                    ),
                ),
                Statement::Assign(
                    5,
                    Rvalue::Binary(
                        BinaryOp::Eq,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(4),
                        Operand::Constant(Ty::Int(IntTy::U64), 0),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(5),
                    vec![Statement::Return(Operand::Constant(Ty::Bool, 0))],
                    Vec::new(),
                ),
                Statement::Assign(
                    5,
                    Rvalue::Binary(
                        BinaryOp::Ne,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(4),
                        Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 1),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(5),
                    vec![
                        Statement::Assign(
                            6,
                            Rvalue::Binary(
                                BinaryOp::Ne,
                                Ty::Int(IntTy::U32),
                                Operand::Copy(2),
                                Operand::Constant(Ty::Int(IntTy::U32), 0),
                            ),
                        ),
                        abort_if(6),
                        Statement::Return(Operand::Constant(Ty::Bool, 0)),
                    ],
                    Vec::new(),
                ),
                Statement::Assign(7, Rvalue::Load(place_scalar(3, Ty::Int(IntTy::U8)))),
                Statement::Assign(
                    5,
                    Rvalue::Binary(
                        BinaryOp::Gt,
                        Ty::Int(IntTy::U8),
                        Operand::Copy(7),
                        Operand::Constant(Ty::Int(IntTy::U8), 1),
                    ),
                ),
                Statement::Cond(
                    Operand::Copy(5),
                    vec![
                        Statement::Assign(
                            6,
                            Rvalue::Binary(
                                BinaryOp::Ne,
                                Ty::Int(IntTy::U32),
                                Operand::Copy(2),
                                Operand::Constant(Ty::Int(IntTy::U32), 0),
                            ),
                        ),
                        abort_if(6),
                        Statement::Return(Operand::Constant(Ty::Bool, 0)),
                    ],
                    Vec::new(),
                ),
                Statement::Assign(
                    5,
                    Rvalue::Binary(
                        BinaryOp::Eq,
                        Ty::Int(IntTy::U8),
                        Operand::Copy(7),
                        Operand::Constant(Ty::Int(IntTy::U8), 1),
                    ),
                ),
                Statement::Return(Operand::Copy(5)),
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
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Bool,
        variables: vec![
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::Bool,
            Ty::Bool,
            Ty::Int(IntTy::U8),
        ],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_write_bool(key: RawPointer, key_len: u32, val: u8) -> ()`
fn build_write_bool_helper() -> Function {
    let body = vec![
        Statement::WithStorage(
            3,
            Ty::Int(IntTy::U8),
            vec![
                Statement::Store(place_scalar(3, Ty::Int(IntTy::U8)), Operand::Copy(2)),
                Statement::Assign(
                    4,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                        vec![
                            Operand::Copy(0),
                            Operand::Copy(1),
                            Operand::Copy(3),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
                        ],
                    ),
                ),
            ],
        ),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];
    Function {
        id: ID_FN_WRITE_BOOL,
        name: "h_write_bool".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::Int(IntTy::U8)],
        result: Ty::Unit,
        variables: vec![Ty::RawPointer, Ty::Int(IntTy::U64)],
        entry: Entry::Start,
        body,
    }
}

/// `fn h_read_addr20(key: RawPointer, key_len: u32, out: RawPointer, strict: u32) -> bool`
/// Reads 20-byte address into `out` (zeroing on absent / non-strict corrupt) and returns `addr != [0u8; 20]`.
fn build_read_addr20_helper() -> Function {
    // Params: 0 = key, 1 = key_len, 2 = out, 3 = strict
    // Vars: 4 = desc (u64), 5 = cond (bool), 6 = is_strict (bool), 7 = unit,
    //       8 = i (u32), 9 = acc (u8), 10 = byte (u8)
    let body = vec![
        Statement::Assign(
            4,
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
            5,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(5),
            vec![
                call_fn(
                    7,
                    ID_FN_ZERO_BYTES,
                    vec![Operand::Copy(2), Operand::Constant(Ty::Int(IntTy::U32), 20)],
                ),
                Statement::Return(Operand::Constant(Ty::Bool, 0)),
            ],
            Vec::new(),
        ),
        Statement::Assign(
            5,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 20),
            ),
        ),
        Statement::Cond(
            Operand::Copy(5),
            vec![
                Statement::Assign(
                    6,
                    Rvalue::Binary(
                        BinaryOp::Ne,
                        Ty::Int(IntTy::U32),
                        Operand::Copy(3),
                        Operand::Constant(Ty::Int(IntTy::U32), 0),
                    ),
                ),
                abort_if(6),
                call_fn(
                    7,
                    ID_FN_ZERO_BYTES,
                    vec![Operand::Copy(2), Operand::Constant(Ty::Int(IntTy::U32), 20)],
                ),
                Statement::Return(Operand::Constant(Ty::Bool, 0)),
            ],
            Vec::new(),
        ),
        Statement::Assign(
            8,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U32), 0)),
        ),
        Statement::Assign(9, Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U8), 0))),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                5,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(8),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ),
            ),
            Statement::Cond(Operand::Copy(5), vec![Statement::Exit(1)], Vec::new()),
            Statement::Assign(10, Rvalue::Load(place_u8_at(2, Operand::Copy(8)))),
            Statement::Assign(
                9,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Int(IntTy::U8),
                    Operand::Copy(9),
                    Operand::Copy(10),
                ),
            ),
            Statement::Assign(
                8,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U32),
                    Operand::Copy(8),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ),
            ),
        ])]),
        Statement::Assign(
            5,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U8),
                Operand::Copy(9),
                Operand::Constant(Ty::Int(IntTy::U8), 0),
            ),
        ),
        Statement::Return(Operand::Copy(5)),
    ];
    Function {
        id: ID_FN_READ_ADDR20,
        name: "h_read_addr20".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![
            Ty::RawPointer,
            Ty::Int(IntTy::U32),
            Ty::RawPointer,
            Ty::Int(IntTy::U32),
        ],
        result: Ty::Bool,
        variables: vec![
            Ty::Int(IntTy::U64),
            Ty::Bool,
            Ty::Bool,
            Ty::Unit,
            Ty::Int(IntTy::U32),
            Ty::Int(IntTy::U8),
            Ty::Int(IntTy::U8),
        ],
        entry: Entry::Start,
        body,
    }
}

/// Lowered MIR adapter-registry membership check:
/// `fn h_registry_check(registry_ptr: RawPointer, adapter_ptr: RawPointer) -> ()`
/// Reads `b"mreg\x01" || registry[20] || adapter[20]` (45 bytes) and aborts if not registered.
fn build_registry_check_helper() -> Function {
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
                        Operand::Constant(Ty::Int(IntTy::U32), 1),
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

// ============================================================================
// Lowered MIR entrypoints (all 13 `rattle_morpho_v2::adapter` operations)
// ============================================================================

/// Entry 0 (`view`): `e00_adapters_len() -> u64 LE` (8B)
fn build_adapters_len_entry(len_key_len: u64) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Vars: 2 = cond, 3 = input_ref, 4 = key_ptr, 5 = len (u64), 6 = ptr64, 7 = ret_desc
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::Assign(4, Rvalue::StaticPointer(ID_STATIC_ADAPTERS_LEN_KEY)),
        call_fn(
            5,
            ID_FN_READ_U64,
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), len_key_len),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ],
        ),
        Statement::Store(place_scalar(3, Ty::Int(IntTy::U64)), Operand::Copy(5)),
    ];
    body.extend(return_fixed_desc_stmts(0, 8, 6, 7));
    Function {
        id: ID_FN_ADAPTERS_LEN,
        name: "e00_adapters_len".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 1 (`view`): `e01_adapter_at(index: u64 LE) -> Address` (20B)
fn build_adapter_at_entry(len_key_len: u64, arr_key_len: u64) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: [KeyBuf]
    // Vars: 2 = cond, 3 = input_ref, 4 = index (u64), 5 = key_ptr, 6 = len (u64),
    //       7 = key_buf, 8 = unit, 9 = nonzero (bool), 10 = ptr64, 11 = ret_desc
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 8),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::Assign(4, Rvalue::Load(place_scalar(3, Ty::Int(IntTy::U64)))),
        Statement::Assign(5, Rvalue::StaticPointer(ID_STATIC_ADAPTERS_LEN_KEY)),
        call_fn(
            6,
            ID_FN_READ_U64,
            vec![
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), len_key_len),
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            ],
        ),
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ge,
                Ty::Int(IntTy::U64),
                Operand::Copy(4),
                Operand::Copy(6),
            ),
        ),
        abort_if(2),
        Statement::WithStorage(
            7,
            Ty::Term(0),
            vec![
                call_fn(
                    8,
                    ID_FN_BUILD_ARRAY_KEY,
                    vec![Operand::Copy(4), Operand::Copy(7)],
                ),
                call_fn(
                    9,
                    ID_FN_READ_ADDR20,
                    vec![
                        Operand::Copy(7),
                        Operand::Constant(Ty::Int(IntTy::U32), arr_key_len),
                        Operand::Copy(3),
                        Operand::Constant(Ty::Int(IntTy::U32), 1),
                    ],
                ),
            ],
        ),
    ];
    body.extend(return_fixed_desc_stmts(0, 20, 10, 11));
    Function {
        id: ID_FN_ADAPTER_AT,
        name: "e01_adapter_at".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_KEY_BUF, Vec::new())],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::RawPointer,
            Ty::Unit,
            Ty::Bool,
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 2 (`view`): `e02_is_adapter(adapter: Address) -> bool` (1B)
fn build_is_adapter_entry(is_adapter_pfx_len: u64) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: [KeyBuf]
    // Vars: 2 = cond, 3 = input_ref, 4 = key_buf, 5 = tmp_pfx, 6 = tmp_dst,
    //       7 = unit, 8 = flag (bool), 9 = flag_u8, 10 = ptr64, 11 = ret_desc
    let is_adapter_key_len = is_adapter_pfx_len + 20;
    let mut inner = build_key2_stmts(
        ID_STATIC_IS_ADAPTER_PFX,
        is_adapter_pfx_len,
        3,
        20,
        4,
        5,
        6,
        7,
    );
    inner.push(call_fn(
        8,
        ID_FN_READ_BOOL,
        vec![
            Operand::Copy(4),
            Operand::Constant(Ty::Int(IntTy::U32), is_adapter_key_len),
            Operand::Constant(Ty::Int(IntTy::U32), 0),
        ],
    ));
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(4, Ty::Term(0), inner),
        Statement::Assign(
            9,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U8), Operand::Copy(8)),
        ),
        Statement::Store(place_scalar(3, Ty::Int(IntTy::U8)), Operand::Copy(9)),
    ];
    body.extend(return_fixed_desc_stmts(0, 1, 10, 11));
    Function {
        id: ID_FN_IS_ADAPTER,
        name: "e02_is_adapter".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_KEY_BUF, Vec::new())],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Unit,
            Ty::Bool,
            Ty::Int(IntTy::U8),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 3 (`mut`): `e03_add_adapter(adapter: Address) -> ()`
fn build_add_adapter_entry(
    is_adapter_pfx_len: u64,
    len_key_len: u64,
    arr_key_len: u64,
) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: [KeyBuf]
    // Vars: 2 = cond, 3 = input_ref, 4 = key_buf, 5 = tmp_pfx, 6 = tmp_dst,
    //       7 = unit, 8 = exists (bool), 9 = len (u64), 10 = new_len (u64),
    //       11 = status (u64), 12 = len_buf (RawPointer), 13 = ptr64, 14 = ret_desc
    let is_adapter_key_len = is_adapter_pfx_len + 20;
    let mut inner = build_key2_stmts(
        ID_STATIC_IS_ADAPTER_PFX,
        is_adapter_pfx_len,
        3,
        20,
        4,
        5,
        6,
        7,
    );
    inner.extend([
        call_fn(
            8,
            ID_FN_READ_BOOL,
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), is_adapter_key_len),
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            ],
        ),
        abort_if(8), // Duplicate add -> InvalidInput
        Statement::Assign(5, Rvalue::StaticPointer(ID_STATIC_ADAPTERS_LEN_KEY)),
        call_fn(
            9,
            ID_FN_READ_U64,
            vec![
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), len_key_len),
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            ],
        ),
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ge,
                Ty::Int(IntTy::U64),
                Operand::Copy(9),
                Operand::Constant(Ty::Int(IntTy::U64), MAX_ADAPTERS as u64),
            ),
        ),
        abort_if(2), // Capacity bound MAX_ADAPTERS -> InvalidInput
        Statement::Assign(
            10,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(9),
                Operand::Constant(Ty::Int(IntTy::U64), 1),
            ),
        ),
        call_fn(
            7,
            ID_FN_BUILD_ARRAY_KEY,
            vec![Operand::Copy(9), Operand::Copy(4)],
        ),
        Statement::Assign(
            11,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                vec![
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), arr_key_len),
                    Operand::Copy(3),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ],
            ),
        ),
        Statement::Assign(5, Rvalue::StaticPointer(ID_STATIC_ADAPTERS_LEN_KEY)),
        call_fn(
            7,
            ID_FN_WRITE_U64,
            vec![
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), len_key_len),
                Operand::Copy(10),
            ],
        ),
    ]);
    inner.extend(build_key2_stmts(
        ID_STATIC_IS_ADAPTER_PFX,
        is_adapter_pfx_len,
        3,
        20,
        4,
        5,
        6,
        7,
    ));
    inner.extend([
        call_fn(
            7,
            ID_FN_WRITE_BOOL,
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), is_adapter_key_len),
                Operand::Constant(Ty::Int(IntTy::U8), 1),
            ],
        ),
        // Emit canonical 29-byte log `[LOG_OP_ADD_ADAPTER || adapter(20) || new_len_le(8)]`.
        Statement::Store(
            place_u8_at(4, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), u64::from(LOG_OP_ADD_ADAPTER)),
        ),
        Statement::Assign(
            6,
            Rvalue::AddressOf(place_u8_at(4, Operand::Constant(Ty::Int(IntTy::U32), 1))),
        ),
        call_fn(
            7,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(3),
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ],
        ),
        Statement::WithStorage(
            12,
            Ty::Int(IntTy::U64),
            vec![
                Statement::Store(place_scalar(12, Ty::Int(IntTy::U64)), Operand::Copy(10)),
                Statement::Assign(
                    6,
                    Rvalue::AddressOf(place_u8_at(4, Operand::Constant(Ty::Int(IntTy::U32), 21))),
                ),
                call_fn(
                    7,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(12),
                        Operand::Copy(6),
                        Operand::Constant(Ty::Int(IntTy::U32), 8),
                    ],
                ),
            ],
        ),
        Statement::Assign(
            11,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"report".to_vec()),
                vec![Operand::Copy(4), Operand::Constant(Ty::Int(IntTy::U32), 29)],
            ),
        ),
    ]);

    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(4, Ty::Term(0), inner),
    ];
    body.extend(return_fixed_desc_stmts(0, 0, 13, 14));
    Function {
        id: ID_FN_ADD_ADAPTER,
        name: "e03_add_adapter".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_KEY_BUF, Vec::new())],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 2: cond
            Ty::RawPointer,      // 3: input_ref
            Ty::RawPointer,      // 4: key_buf
            Ty::RawPointer,      // 5: tmp_pfx
            Ty::RawPointer,      // 6: tmp_dst
            Ty::Unit,            // 7: unit
            Ty::Bool,            // 8: exists
            Ty::Int(IntTy::U64), // 9: len
            Ty::Int(IntTy::U64), // 10: new_len
            Ty::Int(IntTy::U64), // 11: status
            Ty::RawPointer,      // 12: len_buf
            Ty::Int(IntTy::U64), // 13: ptr64
            Ty::Int(IntTy::U64), // 14: ret_desc
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 4 (`mut`): `e04_remove_adapter(adapter: Address) -> ()`
/// Exact swap-with-last removal with vacated tail cleared via direct `STORAGE_REMOVE`.
fn build_remove_adapter_entry(
    is_adapter_pfx_len: u64,
    len_key_len: u64,
    arr_key_len: u64,
) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: 0 = KeyBuf, 1 = Addr20
    // Vars:
    //  2 = cond (bool)
    //  3 = input_ref (RawPointer)
    //  4 = key_buf (RawPointer)
    //  5 = addr_buf (RawPointer)
    //  6 = tmp_pfx (RawPointer)
    //  7 = tmp_dst (RawPointer)
    //  8 = unit (Unit)
    //  9 = flag (bool)
    // 10 = len (u64)
    // 11 = i (u64)
    // 12 = found (bool)
    // 13 = found_idx (u64)
    // 14 = last_idx (u64)
    // 15 = status (u64)
    // 16 = len_buf (RawPointer)
    // 17 = ptr64 (u64)
    // 18 = ret_desc (u64)
    let is_adapter_key_len = is_adapter_pfx_len + 20;
    let mut inner = build_key2_stmts(
        ID_STATIC_IS_ADAPTER_PFX,
        is_adapter_pfx_len,
        3,
        20,
        4,
        6,
        7,
        8,
    );
    inner.extend([
        call_fn(
            9,
            ID_FN_READ_BOOL,
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), is_adapter_key_len),
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            ],
        ),
        Statement::Assign(2, Rvalue::Unary(UnaryOp::Not, Ty::Bool, Operand::Copy(9))),
        abort_if(2), // NotAdapter
        Statement::Assign(6, Rvalue::StaticPointer(ID_STATIC_ADAPTERS_LEN_KEY)),
        call_fn(
            10,
            ID_FN_READ_U64,
            vec![
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U32), len_key_len),
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            ],
        ),
        Statement::Assign(
            11,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ),
        Statement::Assign(12, Rvalue::Operand(Operand::Constant(Ty::Bool, 0))),
        Statement::Assign(
            13,
            Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U64), 0)),
        ),
        Statement::Block(vec![Statement::Loop(vec![
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Ge,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(11),
                    Operand::Copy(10),
                ),
            ),
            Statement::Cond(Operand::Copy(2), vec![Statement::Exit(1)], Vec::new()),
            call_fn(
                8,
                ID_FN_BUILD_ARRAY_KEY,
                vec![Operand::Copy(11), Operand::Copy(4)],
            ),
            call_fn(
                9,
                ID_FN_READ_ADDR20,
                vec![
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), arr_key_len),
                    Operand::Copy(5),
                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                ],
            ),
            call_fn(2, ID_FN_ADDR20_EQ, vec![Operand::Copy(5), Operand::Copy(3)]),
            Statement::Cond(
                Operand::Copy(2),
                vec![
                    Statement::Assign(12, Rvalue::Operand(Operand::Constant(Ty::Bool, 1))),
                    Statement::Assign(13, Rvalue::Operand(Operand::Copy(11))),
                    Statement::Exit(1),
                ],
                Vec::new(),
            ),
            Statement::Assign(
                11,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U64),
                    Operand::Copy(11),
                    Operand::Constant(Ty::Int(IntTy::U64), 1),
                ),
            ),
        ])]),
        Statement::Assign(2, Rvalue::Unary(UnaryOp::Not, Ty::Bool, Operand::Copy(12))),
        abort_if(2), // StorageFailure (inconsistent allowlist)
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(10),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        abort_if(2),
        Statement::Assign(
            14,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(10),
                Operand::Constant(Ty::Int(IntTy::U64), 1),
            ),
        ),
        // If `found_idx != last_idx`, swap tail element into `found_idx`.
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(13),
                Operand::Copy(14),
            ),
        ),
        Statement::Cond(
            Operand::Copy(2),
            vec![
                call_fn(
                    8,
                    ID_FN_BUILD_ARRAY_KEY,
                    vec![Operand::Copy(14), Operand::Copy(4)],
                ),
                call_fn(
                    9,
                    ID_FN_READ_ADDR20,
                    vec![
                        Operand::Copy(4),
                        Operand::Constant(Ty::Int(IntTy::U32), arr_key_len),
                        Operand::Copy(5),
                        Operand::Constant(Ty::Int(IntTy::U32), 1),
                    ],
                ),
                call_fn(
                    8,
                    ID_FN_BUILD_ARRAY_KEY,
                    vec![Operand::Copy(13), Operand::Copy(4)],
                ),
                Statement::Assign(
                    15,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                        vec![
                            Operand::Copy(4),
                            Operand::Constant(Ty::Int(IntTy::U32), arr_key_len),
                            Operand::Copy(5),
                            Operand::Constant(Ty::Int(IntTy::U32), 20),
                        ],
                    ),
                ),
            ],
            Vec::new(),
        ),
        // Clear vacated tail slot via direct `STORAGE_REMOVE` (SYSCALL 7).
        call_fn(
            8,
            ID_FN_BUILD_ARRAY_KEY,
            vec![Operand::Copy(14), Operand::Copy(4)],
        ),
        Statement::Assign(
            15,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_remove".to_vec()),
                vec![
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), arr_key_len),
                ],
            ),
        ),
        Statement::Assign(6, Rvalue::StaticPointer(ID_STATIC_ADAPTERS_LEN_KEY)),
        call_fn(
            8,
            ID_FN_WRITE_U64,
            vec![
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U32), len_key_len),
                Operand::Copy(14),
            ],
        ),
    ]);
    inner.extend(build_key2_stmts(
        ID_STATIC_IS_ADAPTER_PFX,
        is_adapter_pfx_len,
        3,
        20,
        4,
        6,
        7,
        8,
    ));
    inner.extend([
        call_fn(
            8,
            ID_FN_WRITE_BOOL,
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), is_adapter_key_len),
                Operand::Constant(Ty::Int(IntTy::U8), 0),
            ],
        ),
        // Emit canonical 29-byte log `[LOG_OP_REMOVE_ADAPTER || adapter(20) || last_idx_le(8)]`.
        Statement::Store(
            place_u8_at(4, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), u64::from(LOG_OP_REMOVE_ADAPTER)),
        ),
        Statement::Assign(
            7,
            Rvalue::AddressOf(place_u8_at(4, Operand::Constant(Ty::Int(IntTy::U32), 1))),
        ),
        call_fn(
            8,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(3),
                Operand::Copy(7),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ],
        ),
        Statement::WithStorage(
            16,
            Ty::Int(IntTy::U64),
            vec![
                Statement::Store(place_scalar(16, Ty::Int(IntTy::U64)), Operand::Copy(14)),
                Statement::Assign(
                    7,
                    Rvalue::AddressOf(place_u8_at(4, Operand::Constant(Ty::Int(IntTy::U32), 21))),
                ),
                call_fn(
                    8,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(16),
                        Operand::Copy(7),
                        Operand::Constant(Ty::Int(IntTy::U32), 8),
                    ],
                ),
            ],
        ),
        Statement::Assign(
            15,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"report".to_vec()),
                vec![Operand::Copy(4), Operand::Constant(Ty::Int(IntTy::U32), 29)],
            ),
        ),
    ]);

    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(
            4,
            Ty::Term(0),
            vec![Statement::WithStorage(5, Ty::Term(1), inner)],
        ),
    ];
    body.extend(return_fixed_desc_stmts(0, 0, 17, 18));
    Function {
        id: ID_FN_REMOVE_ADAPTER,
        name: "e04_remove_adapter".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
                Term::Named(ID_TYPE_ADDR20, Vec::new()),
            ],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 2: cond
            Ty::RawPointer,      // 3: input_ref
            Ty::RawPointer,      // 4: key_buf
            Ty::RawPointer,      // 5: addr_buf
            Ty::RawPointer,      // 6: tmp_pfx
            Ty::RawPointer,      // 7: tmp_dst
            Ty::Unit,            // 8: unit
            Ty::Bool,            // 9: flag
            Ty::Int(IntTy::U64), // 10: len
            Ty::Int(IntTy::U64), // 11: i
            Ty::Bool,            // 12: found
            Ty::Int(IntTy::U64), // 13: found_idx
            Ty::Int(IntTy::U64), // 14: last_idx
            Ty::Int(IntTy::U64), // 15: status
            Ty::RawPointer,      // 16: len_buf
            Ty::Int(IntTy::U64), // 17: ptr64
            Ty::Int(IntTy::U64), // 18: ret_desc
        ],
        entry: Entry::Start,
        body,
    }
}

/// Shared builder for total 20-byte scalar address getters (`adapter_registry`, `liquidity_adapter`).
fn build_scalar_addr20_getter(id: u64, name: &str, key_static_id: u64, key_len: u64) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Vars: 2 = cond, 3 = input_ref, 4 = key_ptr, 5 = nonzero, 6 = ptr64, 7 = ret_desc
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::Assign(4, Rvalue::StaticPointer(key_static_id)),
        call_fn(
            5,
            ID_FN_READ_ADDR20,
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), key_len),
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ],
        ),
    ];
    body.extend(return_fixed_desc_stmts(0, 20, 6, 7));
    Function {
        id,
        name: name.to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Bool,
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 6 (`mut`): `e06_set_adapter_registry(new_registry: Address) -> ()`
fn build_set_adapter_registry_entry(reg_key_len: u64) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: [KeyBuf]
    // Vars: 2 = cond, 3 = input_ref, 4 = key_ptr, 5 = status (u64),
    //       6 = log_buf, 7 = tmp_dst, 8 = unit, 9 = ptr64, 10 = ret_desc
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::Assign(4, Rvalue::StaticPointer(ID_STATIC_REGISTRY_KEY)),
        Statement::Assign(
            5,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                vec![
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), reg_key_len),
                    Operand::Copy(3),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ],
            ),
        ),
        Statement::WithStorage(
            6,
            Ty::Term(0),
            vec![
                Statement::Store(
                    place_u8_at(6, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                    Operand::Constant(Ty::Int(IntTy::U8), u64::from(LOG_OP_SET_REGISTRY)),
                ),
                Statement::Assign(
                    7,
                    Rvalue::AddressOf(place_u8_at(6, Operand::Constant(Ty::Int(IntTy::U32), 1))),
                ),
                call_fn(
                    8,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(3),
                        Operand::Copy(7),
                        Operand::Constant(Ty::Int(IntTy::U32), 20),
                    ],
                ),
                Statement::Assign(
                    5,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"report".to_vec()),
                        vec![Operand::Copy(6), Operand::Constant(Ty::Int(IntTy::U32), 21)],
                    ),
                ),
            ],
        ),
    ];
    body.extend(return_fixed_desc_stmts(0, 0, 9, 10));
    Function {
        id: ID_FN_SET_ADAPTER_REGISTRY,
        name: "e06_set_adapter_registry".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_KEY_BUF, Vec::new())],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Unit,
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 7 (`view`): `e07_require_adapter_in_registry(adapter: Address) -> ()`
fn build_require_adapter_in_registry_entry(is_adapter_pfx_len: u64, reg_key_len: u64) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: 0 = KeyBuf, 1 = Addr20
    // Vars: 2 = cond, 3 = input_ref, 4 = key_buf, 5 = reg_buf, 6 = tmp_pfx,
    //       7 = tmp_dst, 8 = unit, 9 = flag (bool), 10 = ptr64, 11 = ret_desc
    let is_adapter_key_len = is_adapter_pfx_len + 20;
    let mut inner = build_key2_stmts(
        ID_STATIC_IS_ADAPTER_PFX,
        is_adapter_pfx_len,
        3,
        20,
        4,
        6,
        7,
        8,
    );
    inner.extend([
        call_fn(
            9,
            ID_FN_READ_BOOL,
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), is_adapter_key_len),
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            ],
        ),
        Statement::Assign(2, Rvalue::Unary(UnaryOp::Not, Ty::Bool, Operand::Copy(9))),
        abort_if(2), // NotAdapter (before reading registry or consulting registry port)
        Statement::Assign(6, Rvalue::StaticPointer(ID_STATIC_REGISTRY_KEY)),
        call_fn(
            9,
            ID_FN_READ_ADDR20,
            vec![
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U32), reg_key_len),
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), 1),
            ],
        ),
        Statement::Cond(
            Operand::Copy(9),
            vec![call_fn(
                8,
                ID_FN_REGISTRY_CHECK,
                vec![Operand::Copy(5), Operand::Copy(3)],
            )],
            Vec::new(),
        ),
    ]);
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(
            4,
            Ty::Term(0),
            vec![Statement::WithStorage(5, Ty::Term(1), inner)],
        ),
    ];
    body.extend(return_fixed_desc_stmts(0, 0, 10, 11));
    Function {
        id: ID_FN_REQUIRE_ADAPTER_IN_REGISTRY,
        name: "e07_require_adapter_in_registry".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
                Term::Named(ID_TYPE_ADDR20, Vec::new()),
            ],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Unit,
            Ty::Bool,
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 8 (`view`): `e08_force_deallocate_penalty(adapter: Address) -> U256 BE` (32B)
fn build_force_deallocate_penalty_entry(penalty_pfx_len: u64) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: [KeyBuf]
    // Vars: 2 = cond, 3 = input_ref, 4 = key_buf, 5 = tmp_pfx, 6 = tmp_dst,
    //       7 = unit, 8 = desc (u64), 9 = ptr64, 10 = ret_desc
    let penalty_key_len = penalty_pfx_len + 20;
    let mut inner = build_key2_stmts(ID_STATIC_PENALTY_PFX, penalty_pfx_len, 3, 20, 4, 5, 6, 7);
    inner.extend([
        Statement::Assign(
            8,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), penalty_key_len),
                    Operand::Copy(3),
                    Operand::Constant(Ty::Int(IntTy::U32), 32),
                ],
            ),
        ),
        // Absent or corrupt length != 32 yields `U256::ZERO` (matches `unwrap_or(U256::ZERO)`).
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(8),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 32),
            ),
        ),
        Statement::Cond(
            Operand::Copy(2),
            vec![call_fn(
                7,
                ID_FN_ZERO_BYTES,
                vec![Operand::Copy(3), Operand::Constant(Ty::Int(IntTy::U32), 32)],
            )],
            Vec::new(),
        ),
    ]);
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(4, Ty::Term(0), inner),
    ];
    body.extend(return_fixed_desc_stmts(0, 32, 9, 10));
    Function {
        id: ID_FN_FORCE_DEALLOCATE_PENALTY,
        name: "e08_force_deallocate_penalty".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_KEY_BUF, Vec::new())],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Unit,
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 9 (`mut`): `e09_set_force_deallocate_penalty(adapter[20] || penalty_be[32]) -> ()`
fn build_set_force_deallocate_penalty_entry(penalty_pfx_len: u64) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: 0 = U256Slot, 1 = KeyBuf
    // Vars: 2 = cond, 3 = input_ref, 4 = pen_be_in, 5 = pen_slot, 6 = max_slot,
    //       7 = key_buf, 8 = tmp_pfx, 9 = tmp_dst, 10 = unit, 11 = status (u64),
    //       12 = ptr64, 13 = ret_desc
    let penalty_key_len = penalty_pfx_len + 20;
    let mut inner = vec![
        // Copy 32B BE penalty from unaligned offset 20 into 8B-aligned `pen_slot`.
        call_fn(
            10,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(4),
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ],
        ),
        call_fn(
            10,
            ID_FN_SWAP_U256,
            vec![Operand::Copy(5), Operand::Copy(5)],
        ),
        Statement::Store(
            place_field(6, 0, 0),
            Operand::Constant(Ty::Int(IntTy::U64), 0),
        ),
        Statement::Store(
            place_field(6, 0, 1),
            Operand::Constant(Ty::Int(IntTy::U64), 0),
        ),
        Statement::Store(
            place_field(6, 0, 2),
            Operand::Constant(Ty::Int(IntTy::U64), 0),
        ),
        Statement::Store(
            place_field(6, 0, 3),
            Operand::Constant(Ty::Int(IntTy::U64), MAX_PENALTY_U64),
        ),
        // Full 4-limb U256 bound check: abort if `MAX_FORCE_DEALLOCATE_PENALTY < penalty`.
        call_fn(2, ID_FN_U256_LT, vec![Operand::Copy(6), Operand::Copy(5)]),
        abort_if(2), // PenaltyTooHigh
    ];
    inner.extend(build_key2_stmts(
        ID_STATIC_PENALTY_PFX,
        penalty_pfx_len,
        3,
        20,
        7,
        8,
        9,
        10,
    ));
    inner.extend([
        Statement::Assign(
            11,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                vec![
                    Operand::Copy(7),
                    Operand::Constant(Ty::Int(IntTy::U32), penalty_key_len),
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), 32),
                ],
            ),
        ),
        // Emit canonical 53-byte log `[LOG_OP_SET_PENALTY || adapter(20) || penalty_be(32)]`.
        Statement::Store(
            place_u8_at(7, Operand::Constant(Ty::Int(IntTy::U32), 0)),
            Operand::Constant(Ty::Int(IntTy::U8), u64::from(LOG_OP_SET_PENALTY)),
        ),
        Statement::Assign(
            9,
            Rvalue::AddressOf(place_u8_at(7, Operand::Constant(Ty::Int(IntTy::U32), 1))),
        ),
        call_fn(
            10,
            ID_FN_COPY_BYTES,
            vec![
                Operand::Copy(3),
                Operand::Copy(9),
                Operand::Constant(Ty::Int(IntTy::U32), 52),
            ],
        ),
        Statement::Assign(
            11,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"report".to_vec()),
                vec![Operand::Copy(7), Operand::Constant(Ty::Int(IntTy::U32), 53)],
            ),
        ),
    ]);

    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 52),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::Assign(
            4,
            Rvalue::AddressOf(place_u8_at(3, Operand::Constant(Ty::Int(IntTy::U32), 20))),
        ),
        Statement::WithStorage(
            5,
            Ty::Term(0),
            vec![Statement::WithStorage(
                6,
                Ty::Term(0),
                vec![Statement::WithStorage(7, Ty::Term(1), inner)],
            )],
        ),
    ];
    body.extend(return_fixed_desc_stmts(0, 0, 12, 13));
    Function {
        id: ID_FN_SET_FORCE_DEALLOCATE_PENALTY,
        name: "e09_set_force_deallocate_penalty".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
                Term::Named(ID_TYPE_KEY_BUF, Vec::new()),
            ],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 2: cond
            Ty::RawPointer,      // 3: input_ref
            Ty::RawPointer,      // 4: pen_be_in
            Ty::RawPointer,      // 5: pen_slot
            Ty::RawPointer,      // 6: max_slot
            Ty::RawPointer,      // 7: key_buf
            Ty::RawPointer,      // 8: tmp_pfx
            Ty::RawPointer,      // 9: tmp_dst
            Ty::Unit,            // 10: unit
            Ty::Int(IntTy::U64), // 11: status
            Ty::Int(IntTy::U64), // 12: ptr64
            Ty::Int(IntTy::U64), // 13: ret_desc
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 11 (`view`): `e11_liquidity_data() -> Bytes` (`0..=MAX_ACTION_BYTES`)
fn build_liquidity_data_entry(liq_data_key_len: u64) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Vars: 2 = cond, 3 = input_ref, 4 = key_ptr, 5 = desc (u64),
    //       6 = actual_len (u64), 7 = ptr64, 8 = shifted_len, 9 = ret_desc
    let body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 0),
            ),
        ),
        abort_if(2),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::Assign(4, Rvalue::StaticPointer(ID_STATIC_LIQ_DATA_KEY)),
        Statement::Assign(
            5,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_read".to_vec()),
                vec![
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), liq_data_key_len),
                    Operand::Copy(3),
                    Operand::Constant(Ty::Int(IntTy::U32), MAX_ACTION_BYTES as u64),
                ],
            ),
        ),
        Statement::Assign(
            7,
            Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(0)),
        ),
        // Absent -> return 0 bytes.
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(2),
            vec![Statement::Return(Operand::Copy(7))],
            Vec::new(),
        ),
        Statement::Assign(
            6,
            Rvalue::Binary(
                BinaryOp::BitAnd,
                Ty::Int(IntTy::U64),
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U64), 0x7FFF_FFFF_FFFF_FFFF),
            ),
        ),
        // Present value larger than MAX_ACTION_BYTES was not written into output; return empty.
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U64), MAX_ACTION_BYTES as u64),
            ),
        ),
        Statement::Cond(
            Operand::Copy(2),
            vec![Statement::Return(Operand::Copy(7))],
            Vec::new(),
        ),
        Statement::Assign(
            8,
            Rvalue::Binary(
                BinaryOp::Shl(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U64), 32),
            ),
        ),
        Statement::Assign(
            9,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(7),
                Operand::Copy(8),
            ),
        ),
        Statement::Return(Operand::Copy(9)),
    ];
    Function {
        id: ID_FN_LIQUIDITY_DATA,
        name: "e11_liquidity_data".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,
            Ty::RawPointer,
            Ty::RawPointer,
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
            Ty::Int(IntTy::U64),
        ],
        entry: Entry::Start,
        body,
    }
}

/// Entry 12 (`mut`): `e12_set_liquidity_adapter_and_data(adapter[20] || data[..]) -> ()`
fn build_set_liquidity_adapter_and_data_entry(
    liq_adapter_key_len: u64,
    liq_data_key_len: u64,
) -> Function {
    // Params: 0 = input_ptr, 1 = input_len
    // Terms: [KeyBuf]
    // Vars: 2 = cond, 3 = data_len (u32), 4 = input_ref, 5 = data_ptr,
    //       6 = key_ptr, 7 = status (u64), 8 = log_buf, 9 = tmp_dst,
    //       10 = len_buf, 11 = unit, 12 = ptr64, 13 = ret_desc
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ),
        ),
        abort_if(2),
        Statement::Assign(
            3,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Strict),
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 20),
            ),
        ),
        // Enforce `data.len() <= MAX_ACTION_BYTES` BEFORE any storage write.
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Gt,
                Ty::Int(IntTy::U32),
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U32), MAX_ACTION_BYTES as u64),
            ),
        ),
        abort_if(2), // InvalidInput
        raw_ptr_from_u32_stmt(4, 0),
        Statement::Assign(
            5,
            Rvalue::AddressOf(place_u8_at(4, Operand::Constant(Ty::Int(IntTy::U32), 20))),
        ),
        Statement::Assign(6, Rvalue::StaticPointer(ID_STATIC_LIQ_ADAPTER_KEY)),
        Statement::Assign(
            7,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                vec![
                    Operand::Copy(6),
                    Operand::Constant(Ty::Int(IntTy::U32), liq_adapter_key_len),
                    Operand::Copy(4),
                    Operand::Constant(Ty::Int(IntTy::U32), 20),
                ],
            ),
        ),
        Statement::Assign(6, Rvalue::StaticPointer(ID_STATIC_LIQ_DATA_KEY)),
        Statement::Assign(
            7,
            Rvalue::Intrinsic(
                Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                vec![
                    Operand::Copy(6),
                    Operand::Constant(Ty::Int(IntTy::U32), liq_data_key_len),
                    Operand::Copy(5),
                    Operand::Copy(3),
                ],
            ),
        ),
        // Emit canonical 25-byte log `[LOG_OP_SET_LIQUIDITY || adapter(20) || data_len_le(4)]`.
        Statement::WithStorage(
            8,
            Ty::Term(0),
            vec![
                Statement::Store(
                    place_u8_at(8, Operand::Constant(Ty::Int(IntTy::U32), 0)),
                    Operand::Constant(Ty::Int(IntTy::U8), u64::from(LOG_OP_SET_LIQUIDITY)),
                ),
                Statement::Assign(
                    9,
                    Rvalue::AddressOf(place_u8_at(8, Operand::Constant(Ty::Int(IntTy::U32), 1))),
                ),
                call_fn(
                    11,
                    ID_FN_COPY_BYTES,
                    vec![
                        Operand::Copy(4),
                        Operand::Copy(9),
                        Operand::Constant(Ty::Int(IntTy::U32), 20),
                    ],
                ),
                Statement::WithStorage(
                    10,
                    Ty::Int(IntTy::U32),
                    vec![
                        Statement::Store(place_scalar(10, Ty::Int(IntTy::U32)), Operand::Copy(3)),
                        Statement::Assign(
                            9,
                            Rvalue::AddressOf(place_u8_at(
                                8,
                                Operand::Constant(Ty::Int(IntTy::U32), 21),
                            )),
                        ),
                        call_fn(
                            11,
                            ID_FN_COPY_BYTES,
                            vec![
                                Operand::Copy(10),
                                Operand::Copy(9),
                                Operand::Constant(Ty::Int(IntTy::U32), 4),
                            ],
                        ),
                    ],
                ),
                Statement::Assign(
                    7,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"report".to_vec()),
                        vec![Operand::Copy(8), Operand::Constant(Ty::Int(IntTy::U32), 25)],
                    ),
                ),
            ],
        ),
    ];
    body.extend(return_fixed_desc_stmts(0, 0, 12, 13));
    Function {
        id: ID_FN_SET_LIQUIDITY_ADAPTER_AND_DATA,
        name: "e12_set_liquidity_adapter_and_data".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_KEY_BUF, Vec::new())],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 2: cond
            Ty::Int(IntTy::U32), // 3: data_len
            Ty::RawPointer,      // 4: input_ref
            Ty::RawPointer,      // 5: data_ptr
            Ty::RawPointer,      // 6: key_ptr
            Ty::Int(IntTy::U64), // 7: status
            Ty::RawPointer,      // 8: log_buf
            Ty::RawPointer,      // 9: tmp_dst
            Ty::RawPointer,      // 10: len_buf
            Ty::Unit,            // 11: unit
            Ty::Int(IntTy::U64), // 12: ptr64
            Ty::Int(IntTy::U64), // 13: ret_desc
        ],
        entry: Entry::Start,
        body,
    }
}

fn adapter_config_type_decls() -> Vec<Declaration> {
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
    vec![u256_slot, addr20, key_buf]
}

struct LoweredAdapterConfigSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    function_count: usize,
    code_bytes: usize,
    static_count: usize,
    export_count: usize,
}

fn build_lowered_adapter_config_slice() -> LoweredAdapterConfigSlice {
    let key_adapters_len = scalar_key(adapter::MODULE, "adapters_len");
    let pfx_adapters_arr = array_key_prefix(adapter::MODULE, "adapters");
    let pfx_is_adapter = map_key_prefix(adapter::MODULE, "is_adapter", 20);
    let key_registry = scalar_key(adapter::MODULE, "adapter_registry");
    let pfx_penalty = map_key_prefix(adapter::MODULE, "force_deallocate_penalty", 20);
    let key_liq_adapter = scalar_key(adapter::MODULE, "liquidity_adapter");
    let key_liq_data = scalar_key(adapter::MODULE, "liquidity_data");

    let arr_pfx_len = pfx_adapters_arr.len() as u64;
    let arr_key_len = arr_pfx_len + 8;

    let mut declarations = adapter_config_type_decls();
    for (ty_id, st_id, name, bytes) in [
        (
            ID_TYPE_STATIC_ADAPTERS_LEN_KEY,
            ID_STATIC_ADAPTERS_LEN_KEY,
            "k_adapters_len",
            key_adapters_len.as_slice(),
        ),
        (
            ID_TYPE_STATIC_ADAPTERS_ARR_PFX,
            ID_STATIC_ADAPTERS_ARR_PFX,
            "pfx_adapters_arr",
            pfx_adapters_arr.as_slice(),
        ),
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
            ID_TYPE_STATIC_PENALTY_PFX,
            ID_STATIC_PENALTY_PFX,
            "pfx_penalty",
            pfx_penalty.as_slice(),
        ),
        (
            ID_TYPE_STATIC_LIQ_ADAPTER_KEY,
            ID_STATIC_LIQ_ADAPTER_KEY,
            "k_liq_adapter",
            key_liq_adapter.as_slice(),
        ),
        (
            ID_TYPE_STATIC_LIQ_DATA_KEY,
            ID_STATIC_LIQ_DATA_KEY,
            "k_liq_data",
            key_liq_data.as_slice(),
        ),
        (
            ID_TYPE_STATIC_MREG_PFX,
            ID_STATIC_MREG_PFX,
            "pfx_mock_registry",
            MOCK_REG_PREFIX,
        ),
    ] {
        let (ty_decl, st_decl) = bytes_static_decls(ty_id, st_id, name, bytes);
        declarations.push(ty_decl);
        declarations.push(st_decl);
    }

    let program = MirProgram {
        functions: vec![
            build_adapters_len_entry(key_adapters_len.len() as u64),
            build_adapter_at_entry(key_adapters_len.len() as u64, arr_key_len),
            build_is_adapter_entry(pfx_is_adapter.len() as u64),
            build_add_adapter_entry(
                pfx_is_adapter.len() as u64,
                key_adapters_len.len() as u64,
                arr_key_len,
            ),
            build_remove_adapter_entry(
                pfx_is_adapter.len() as u64,
                key_adapters_len.len() as u64,
                arr_key_len,
            ),
            build_scalar_addr20_getter(
                ID_FN_ADAPTER_REGISTRY,
                "e05_adapter_registry",
                ID_STATIC_REGISTRY_KEY,
                key_registry.len() as u64,
            ),
            build_set_adapter_registry_entry(key_registry.len() as u64),
            build_require_adapter_in_registry_entry(
                pfx_is_adapter.len() as u64,
                key_registry.len() as u64,
            ),
            build_force_deallocate_penalty_entry(pfx_penalty.len() as u64),
            build_set_force_deallocate_penalty_entry(pfx_penalty.len() as u64),
            build_scalar_addr20_getter(
                ID_FN_LIQUIDITY_ADAPTER,
                "e10_liquidity_adapter",
                ID_STATIC_LIQ_ADAPTER_KEY,
                key_liq_adapter.len() as u64,
            ),
            build_liquidity_data_entry(key_liq_data.len() as u64),
            build_set_liquidity_adapter_and_data_entry(
                key_liq_adapter.len() as u64,
                key_liq_data.len() as u64,
            ),
            build_copy_bytes_helper(),
            build_zero_bytes_helper(),
            build_addr20_eq_helper(),
            build_array_key_helper(arr_pfx_len),
            build_swap_u256_helper(),
            build_u256_lt_helper(),
            build_read_u64_helper(),
            build_write_u64_helper(),
            build_read_bool_helper(),
            build_write_bool_helper(),
            build_read_addr20_helper(),
            build_registry_check_helper(),
        ],
        declarations,
        roots: vec![
            ID_FN_ADAPTERS_LEN,
            ID_FN_ADAPTER_AT,
            ID_FN_IS_ADAPTER,
            ID_FN_ADD_ADAPTER,
            ID_FN_REMOVE_ADAPTER,
            ID_FN_ADAPTER_REGISTRY,
            ID_FN_SET_ADAPTER_REGISTRY,
            ID_FN_REQUIRE_ADAPTER_IN_REGISTRY,
            ID_FN_FORCE_DEALLOCATE_PENALTY,
            ID_FN_SET_FORCE_DEALLOCATE_PENALTY,
            ID_FN_LIQUIDITY_ADAPTER,
            ID_FN_LIQUIDITY_DATA,
            ID_FN_SET_LIQUIDITY_ADAPTER_AND_DATA,
        ],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("Morpho adapter-config MIR lowers directly");
    assert_eq!(lowered.image.functions.len(), 25);
    assert_eq!(
        lowered.entry_points,
        vec![
            FN_ADAPTERS_LEN_IDX,
            FN_ADAPTER_AT_IDX,
            FN_IS_ADAPTER_IDX,
            FN_ADD_ADAPTER_IDX,
            FN_REMOVE_ADAPTER_IDX,
            FN_ADAPTER_REGISTRY_IDX,
            FN_SET_ADAPTER_REGISTRY_IDX,
            FN_REQUIRE_ADAPTER_IN_REGISTRY_IDX,
            FN_FORCE_DEALLOCATE_PENALTY_IDX,
            FN_SET_FORCE_DEALLOCATE_PENALTY_IDX,
            FN_LIQUIDITY_ADAPTER_IDX,
            FN_LIQUIDITY_DATA_IDX,
            FN_SET_LIQUIDITY_ADAPTER_AND_DATA_IDX,
        ]
    );

    // Verify direct syscall bindings (STORAGE_READ=3, STORAGE_WRITE=4, EMIT_LOG=6,
    // STORAGE_REMOVE=7) exist in the lowered code section with zero bytecode patching.
    for syscall_id in [
        v1::STORAGE_READ,
        v1::STORAGE_WRITE,
        v1::EMIT_LOG,
        v1::STORAGE_REMOVE,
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
            selector_id: SEL_ADAPTERS_LEN,
            func_idx: FN_ADAPTERS_LEN_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_ADAPTER_AT,
            func_idx: FN_ADAPTER_AT_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_IS_ADAPTER,
            func_idx: FN_IS_ADAPTER_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_ADD_ADAPTER,
            func_idx: FN_ADD_ADAPTER_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_REMOVE_ADAPTER,
            func_idx: FN_REMOVE_ADAPTER_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_ADAPTER_REGISTRY,
            func_idx: FN_ADAPTER_REGISTRY_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_SET_ADAPTER_REGISTRY,
            func_idx: FN_SET_ADAPTER_REGISTRY_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_REQUIRE_ADAPTER_IN_REGISTRY,
            func_idx: FN_REQUIRE_ADAPTER_IN_REGISTRY_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_FORCE_DEALLOCATE_PENALTY,
            func_idx: FN_FORCE_DEALLOCATE_PENALTY_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_SET_FORCE_DEALLOCATE_PENALTY,
            func_idx: FN_SET_FORCE_DEALLOCATE_PENALTY_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_LIQUIDITY_ADAPTER,
            func_idx: FN_LIQUIDITY_ADAPTER_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_LIQUIDITY_DATA,
            func_idx: FN_LIQUIDITY_DATA_IDX,
            flags: EXPORT_FLAG_VIEW_V1,
        },
        ExportEntry {
            selector_id: SEL_SET_LIQUIDITY_ADAPTER_AND_DATA,
            func_idx: FN_SET_LIQUIDITY_ADAPTER_AND_DATA_IDX,
            flags: 0,
        },
    ];

    let bytecode = lowered.encode();
    let export_count = {
        let validated = vm_interp::validate_bytecode(&bytecode)
            .expect("lowered adapter-config .rvm must pass vm_interp::validate_bytecode");
        assert_eq!(validated.exports().len(), 13);
        validated.exports().len()
    };
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered adapter-config .rvm must pass manifest-free validation");
    let program_id = canonical_bytecode_hash(&bytecode).expect("canonical bytecode hash");

    LoweredAdapterConfigSlice {
        bytecode,
        program_id,
        function_count: lowered.image.functions.len(),
        code_bytes: lowered.image.code.len(),
        static_count: lowered.image.statics.len(),
        export_count,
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

#[allow(clippy::too_many_arguments)]
fn execute_staged_mutator(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    ports: &mut HostAdapterConfigPorts,
    entry_fn: u32,
    op_tag: u8,
    addr_arg: Address,
    raw_input: &[u8],
    budget: Gas,
) -> Result<Gas, ErrorCode> {
    match run_vm_raw_entry(bytecode, host, entry_fn, raw_input, budget) {
        Ok((ret_bytes, gas_used)) => {
            assert!(ret_bytes.is_empty(), "mutator returns empty byte slice");
            let mut cs = host.take_change_set(&ret_bytes);
            let ports_snapshot = ports.clone();
            if let Err(code) = ports.apply_staged_op(op_tag, addr_arg) {
                *ports = ports_snapshot;
                host.finish_vm_failure(code);
                return Err(code);
            }
            if let Err(code) = host.commit_storage_changes(&mut cs) {
                *ports = ports_snapshot;
                host.finish_vm_failure(code);
                return Err(code);
            }
            host.finish_change_set(&cs);
            Ok(gas_used)
        }
        Err(code) => {
            host.finish_vm_failure(code);
            Err(code)
        }
    }
}

fn vm_adapters_len(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
) -> Result<(u64, Gas), ErrorCode> {
    let (bytes, gas) = run_vm_raw_entry(bytecode, host, FN_ADAPTERS_LEN_IDX, &[], VM_GAS_BUDGET)?;
    let arr: [u8; 8] = bytes.as_slice().try_into().expect("8B u64 LE");
    Ok((u64::from_le_bytes(arr), gas))
}

fn vm_adapter_at(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    index: u64,
) -> Result<(Address, Gas), ErrorCode> {
    let (bytes, gas) = run_vm_raw_entry(
        bytecode,
        host,
        FN_ADAPTER_AT_IDX,
        &index.to_le_bytes(),
        VM_GAS_BUDGET,
    )?;
    let arr: Address = bytes.as_slice().try_into().expect("20B Address");
    Ok((arr, gas))
}

fn vm_is_adapter(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    adapter_addr: Address,
) -> Result<(bool, Gas), ErrorCode> {
    let (bytes, gas) = run_vm_raw_entry(
        bytecode,
        host,
        FN_IS_ADAPTER_IDX,
        &adapter_addr,
        VM_GAS_BUDGET,
    )?;
    assert_eq!(bytes.len(), 1);
    assert!(bytes[0] <= 1);
    Ok((bytes[0] == 1, gas))
}

fn vm_add_adapter(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    ports: &mut HostAdapterConfigPorts,
    adapter_addr: Address,
    budget: Gas,
) -> Result<Gas, ErrorCode> {
    execute_staged_mutator(
        bytecode,
        host,
        ports,
        FN_ADD_ADAPTER_IDX,
        LOG_OP_ADD_ADAPTER,
        adapter_addr,
        &adapter_addr,
        budget,
    )
}

fn vm_remove_adapter(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    ports: &mut HostAdapterConfigPorts,
    adapter_addr: Address,
    budget: Gas,
) -> Result<Gas, ErrorCode> {
    execute_staged_mutator(
        bytecode,
        host,
        ports,
        FN_REMOVE_ADAPTER_IDX,
        LOG_OP_REMOVE_ADAPTER,
        adapter_addr,
        &adapter_addr,
        budget,
    )
}

fn vm_adapter_registry(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
) -> Result<(Address, Gas), ErrorCode> {
    let (bytes, gas) =
        run_vm_raw_entry(bytecode, host, FN_ADAPTER_REGISTRY_IDX, &[], VM_GAS_BUDGET)?;
    let arr: Address = bytes.as_slice().try_into().expect("20B Address");
    Ok((arr, gas))
}

fn vm_set_adapter_registry(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    ports: &mut HostAdapterConfigPorts,
    registry_addr: Address,
    budget: Gas,
) -> Result<Gas, ErrorCode> {
    execute_staged_mutator(
        bytecode,
        host,
        ports,
        FN_SET_ADAPTER_REGISTRY_IDX,
        LOG_OP_SET_REGISTRY,
        registry_addr,
        &registry_addr,
        budget,
    )
}

fn vm_require_adapter_in_registry(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    adapter_addr: Address,
) -> Result<Gas, ErrorCode> {
    let (bytes, gas) = run_vm_raw_entry(
        bytecode,
        host,
        FN_REQUIRE_ADAPTER_IN_REGISTRY_IDX,
        &adapter_addr,
        VM_GAS_BUDGET,
    )?;
    assert!(bytes.is_empty());
    Ok(gas)
}

fn vm_force_deallocate_penalty(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    adapter_addr: Address,
) -> Result<(U256, Gas), ErrorCode> {
    let (bytes, gas) = run_vm_raw_entry(
        bytecode,
        host,
        FN_FORCE_DEALLOCATE_PENALTY_IDX,
        &adapter_addr,
        VM_GAS_BUDGET,
    )?;
    let arr: [u8; 32] = bytes.as_slice().try_into().expect("32B BE U256");
    Ok((U256::from_be_bytes(arr), gas))
}

fn vm_set_force_deallocate_penalty(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    ports: &mut HostAdapterConfigPorts,
    adapter_addr: Address,
    penalty: U256,
    budget: Gas,
) -> Result<Gas, ErrorCode> {
    let input = encode_penalty_input(adapter_addr, penalty);
    execute_staged_mutator(
        bytecode,
        host,
        ports,
        FN_SET_FORCE_DEALLOCATE_PENALTY_IDX,
        LOG_OP_SET_PENALTY,
        adapter_addr,
        &input,
        budget,
    )
}

fn vm_liquidity_adapter(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
) -> Result<(Address, Gas), ErrorCode> {
    let (bytes, gas) =
        run_vm_raw_entry(bytecode, host, FN_LIQUIDITY_ADAPTER_IDX, &[], VM_GAS_BUDGET)?;
    let arr: Address = bytes.as_slice().try_into().expect("20B Address");
    Ok((arr, gas))
}

fn vm_liquidity_data(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
) -> Result<(Vec<u8>, Gas), ErrorCode> {
    run_vm_raw_entry(bytecode, host, FN_LIQUIDITY_DATA_IDX, &[], VM_GAS_BUDGET)
}

fn vm_set_liquidity_adapter_and_data(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    ports: &mut HostAdapterConfigPorts,
    adapter_addr: Address,
    data: &[u8],
    budget: Gas,
) -> Result<Gas, ErrorCode> {
    let input = encode_liquidity_input(adapter_addr, data);
    execute_staged_mutator(
        bytecode,
        host,
        ports,
        FN_SET_LIQUIDITY_ADAPTER_AND_DATA_IDX,
        LOG_OP_SET_LIQUIDITY,
        adapter_addr,
        &input,
        budget,
    )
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

// ============================================================================
// Tests
// ============================================================================

#[test]
fn lowered_adapter_config_container_validates_and_matches_empty_defaults() {
    let slice = build_lowered_adapter_config_slice();
    let validated =
        vm_interp::validate_bytecode(&slice.bytecode).expect("validate_bytecode succeeds");
    vm_interp::validate_bytecode_manifest_free(&slice.bytecode)
        .expect("validate_bytecode_manifest_free succeeds");

    // Verify all 13 export selectors resolve with exact view/call flags.
    for (sel, expected_fn, is_view) in [
        (SEL_ADAPTERS_LEN, FN_ADAPTERS_LEN_IDX, true),
        (SEL_ADAPTER_AT, FN_ADAPTER_AT_IDX, true),
        (SEL_IS_ADAPTER, FN_IS_ADAPTER_IDX, true),
        (SEL_ADD_ADAPTER, FN_ADD_ADAPTER_IDX, false),
        (SEL_REMOVE_ADAPTER, FN_REMOVE_ADAPTER_IDX, false),
        (SEL_ADAPTER_REGISTRY, FN_ADAPTER_REGISTRY_IDX, true),
        (SEL_SET_ADAPTER_REGISTRY, FN_SET_ADAPTER_REGISTRY_IDX, false),
        (
            SEL_REQUIRE_ADAPTER_IN_REGISTRY,
            FN_REQUIRE_ADAPTER_IN_REGISTRY_IDX,
            true,
        ),
        (
            SEL_FORCE_DEALLOCATE_PENALTY,
            FN_FORCE_DEALLOCATE_PENALTY_IDX,
            true,
        ),
        (
            SEL_SET_FORCE_DEALLOCATE_PENALTY,
            FN_SET_FORCE_DEALLOCATE_PENALTY_IDX,
            false,
        ),
        (SEL_LIQUIDITY_ADAPTER, FN_LIQUIDITY_ADAPTER_IDX, true),
        (SEL_LIQUIDITY_DATA, FN_LIQUIDITY_DATA_IDX, true),
        (
            SEL_SET_LIQUIDITY_ADAPTER_AND_DATA,
            FN_SET_LIQUIDITY_ADAPTER_AND_DATA_IDX,
            false,
        ),
    ] {
        let entry = resolve_export_selector(validated.exports(), sel, is_view)
            .expect("selector resolves with matching view flag");
        assert_eq!(entry.func_idx, expected_fn);
        assert_eq!(
            resolve_export_selector(validated.exports(), sel, !is_view),
            Err(HostCode::BadSelector)
        );
    }

    // Empty-storage defaults match Rust reference oracle verbatim.
    let ref_store = MemoryStorage::new();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
    let a = addr(0x01);

    assert_eq!(
        vm_adapters_len(&slice.bytecode, &mut host).expect("len").0,
        adapter::adapters_len(&ref_store)
    );
    assert_eq!(
        adapter::adapter_at(&ref_store, 0),
        Err(VaultError::InvalidInput)
    );
    assert_eq!(
        vm_adapter_at(&slice.bytecode, &mut host, 0),
        Err(ErrorCode::UserAbort)
    );
    assert_eq!(
        vm_is_adapter(&slice.bytecode, &mut host, a)
            .expect("is_adapter")
            .0,
        adapter::is_adapter(&ref_store, a)
    );
    assert_eq!(
        vm_is_adapter(&slice.bytecode, &mut host, ZERO_ADDR)
            .expect("is_adapter zero")
            .0,
        adapter::is_adapter(&ref_store, ZERO_ADDR)
    );
    assert_eq!(
        vm_adapter_registry(&slice.bytecode, &mut host)
            .expect("registry")
            .0,
        adapter::adapter_registry(&ref_store)
    );
    assert_eq!(
        vm_force_deallocate_penalty(&slice.bytecode, &mut host, a)
            .expect("penalty")
            .0,
        adapter::force_deallocate_penalty(&ref_store, a)
    );
    assert_eq!(
        vm_liquidity_adapter(&slice.bytecode, &mut host)
            .expect("liq adapter")
            .0,
        adapter::liquidity_adapter(&ref_store)
    );
    assert_eq!(
        vm_liquidity_data(&slice.bytecode, &mut host)
            .expect("liq data")
            .0,
        adapter::liquidity_data(&ref_store)
    );
}

#[test]
fn allowlist_add_remove_swap_order_zero_addr_and_max_capacity_match_oracle() {
    let slice = build_lowered_adapter_config_slice();
    let mut ref_store = MemoryStorage::new();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut ports = HostAdapterConfigPorts::new();

    let fresh_host = |view_mode: bool| {
        NearHost::new(
            TestNearBackend::new(kv.clone()),
            slice.program_id,
            view_mode,
        )
    };

    let a1 = addr(0x01);
    let a2 = addr(0x02);
    let a3 = addr(0x03);
    let a4 = addr(0x04);

    // 1. Add [a1, a2, a3, a4] in exact order.
    for (idx, a) in [a1, a2, a3, a4].into_iter().enumerate() {
        adapter::add_adapter(&mut ref_store, a).expect("oracle add");
        vm_add_adapter(
            &slice.bytecode,
            &mut fresh_host(false),
            &mut ports,
            a,
            VM_GAS_BUDGET,
        )
        .expect("vm add");
        assert_eq!(view.morpho_snapshot(), ref_store);
        assert_eq!(
            kv.borrow().logs.last().cloned(),
            Some(expected_add_remove_log(
                LOG_OP_ADD_ADAPTER,
                a,
                (idx + 1) as u64
            ))
        );
    }

    {
        let mut h = fresh_host(true);
        assert_eq!(vm_adapters_len(&slice.bytecode, &mut h).expect("len").0, 4);
        for (i, expected) in [a1, a2, a3, a4].into_iter().enumerate() {
            assert_eq!(
                vm_adapter_at(&slice.bytecode, &mut h, i as u64)
                    .expect("at")
                    .0,
                expected
            );
            assert!(
                vm_is_adapter(&slice.bytecode, &mut h, expected)
                    .expect("is")
                    .0
            );
        }
        assert_eq!(
            vm_adapter_at(&slice.bytecode, &mut h, 4),
            Err(ErrorCode::UserAbort)
        );
        assert!(
            !vm_is_adapter(&slice.bytecode, &mut h, addr(0x05))
                .expect("is5")
                .0
        );
    }

    // 2. Remove middle (a2 at idx 1): tail (a4) swaps into idx 1 -> [a1, a4, a3]; slot 3 removed.
    adapter::remove_adapter(&mut ref_store, a2).expect("oracle remove a2");
    vm_remove_adapter(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        a2,
        VM_GAS_BUDGET,
    )
    .expect("vm remove a2");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(view.get(&array_key(adapter::MODULE, "adapters", 3)), None);
    assert_eq!(
        kv.borrow().logs.last().cloned(),
        Some(expected_add_remove_log(LOG_OP_REMOVE_ADAPTER, a2, 3))
    );
    {
        let mut h = fresh_host(true);
        assert_eq!(vm_adapters_len(&slice.bytecode, &mut h).expect("len").0, 3);
        assert_eq!(vm_adapter_at(&slice.bytecode, &mut h, 0).expect("0").0, a1);
        assert_eq!(vm_adapter_at(&slice.bytecode, &mut h, 1).expect("1").0, a4);
        assert_eq!(vm_adapter_at(&slice.bytecode, &mut h, 2).expect("2").0, a3);
        assert_eq!(
            vm_adapter_at(&slice.bytecode, &mut h, 3),
            Err(ErrorCode::UserAbort)
        );
        assert!(!vm_is_adapter(&slice.bytecode, &mut h, a2).expect("is a2").0);
    }

    // 3. Remove last (a3 at idx 2) -> [a1, a4]; slot 2 removed.
    adapter::remove_adapter(&mut ref_store, a3).expect("oracle remove a3");
    vm_remove_adapter(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        a3,
        VM_GAS_BUDGET,
    )
    .expect("vm remove a3");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(view.get(&array_key(adapter::MODULE, "adapters", 2)), None);

    // 4. Remove first (a1 at idx 0): tail (a4) swaps into idx 0 -> [a4]; slot 1 removed.
    adapter::remove_adapter(&mut ref_store, a1).expect("oracle remove a1");
    vm_remove_adapter(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        a1,
        VM_GAS_BUDGET,
    )
    .expect("vm remove a1");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(view.get(&array_key(adapter::MODULE, "adapters", 1)), None);

    // 5. Remove sole element (a4 at idx 0) -> []; slot 0 removed.
    adapter::remove_adapter(&mut ref_store, a4).expect("oracle remove a4");
    vm_remove_adapter(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        a4,
        VM_GAS_BUDGET,
    )
    .expect("vm remove a4");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(view.get(&array_key(adapter::MODULE, "adapters", 0)), None);
    assert_eq!(
        vm_adapters_len(&slice.bytecode, &mut fresh_host(true))
            .expect("len 0")
            .0,
        0
    );

    // 6. Re-add previously removed adapter + zero address `[0u8; 20]` (allowed per VaultV2.sol).
    adapter::add_adapter(&mut ref_store, a2).expect("oracle re-add a2");
    vm_add_adapter(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        a2,
        VM_GAS_BUDGET,
    )
    .expect("vm re-add a2");
    assert_eq!(view.morpho_snapshot(), ref_store);

    adapter::add_adapter(&mut ref_store, ZERO_ADDR).expect("oracle add zero");
    vm_add_adapter(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        ZERO_ADDR,
        VM_GAS_BUDGET,
    )
    .expect("vm add zero");
    assert_eq!(view.morpho_snapshot(), ref_store);
    {
        let mut h = fresh_host(true);
        assert_eq!(
            vm_adapters_len(&slice.bytecode, &mut h).expect("len 2").0,
            2
        );
        assert_eq!(
            vm_adapter_at(&slice.bytecode, &mut h, 1).expect("at 1").0,
            ZERO_ADDR
        );
        assert!(
            vm_is_adapter(&slice.bytecode, &mut h, ZERO_ADDR)
                .expect("is zero")
                .0
        );
    }

    adapter::remove_adapter(&mut ref_store, ZERO_ADDR).expect("oracle remove zero");
    vm_remove_adapter(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        ZERO_ADDR,
        VM_GAS_BUDGET,
    )
    .expect("vm remove zero");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert!(
        !vm_is_adapter(&slice.bytecode, &mut fresh_host(true), ZERO_ADDR)
            .expect("zero removed")
            .0
    );

    // 7. Capacity bound `MAX_ADAPTERS` (64): fresh paired stores filled to exact cap.
    let mut cap_ref = MemoryStorage::new();
    let cap_kv = Rc::new(RefCell::new(KvState::default()));
    let cap_view = NamespacedKvView::new(cap_kv.clone(), slice.program_id);
    let mut cap_ports = HostAdapterConfigPorts::new();
    let cap_host = |view_mode: bool| {
        NearHost::new(
            TestNearBackend::new(cap_kv.clone()),
            slice.program_id,
            view_mode,
        )
    };

    for i in 0..MAX_ADAPTERS {
        let mut a = [0u8; 20];
        a[19] = (i as u8).wrapping_add(1);
        a[18] = (i >> 8) as u8;
        adapter::add_adapter(&mut cap_ref, a).expect("oracle fill");
        vm_add_adapter(
            &slice.bytecode,
            &mut cap_host(false),
            &mut cap_ports,
            a,
            VM_GAS_BUDGET,
        )
        .expect("vm fill");
    }
    assert_eq!(cap_view.morpho_snapshot(), cap_ref);
    assert_eq!(
        vm_adapters_len(&slice.bytecode, &mut cap_host(true))
            .expect("cap len")
            .0,
        MAX_ADAPTERS as u64
    );

    // 65th distinct adapter rejects atomically.
    let extra = addr(0xFF);
    let snap_kv = cap_kv.borrow().entries.clone();
    let snap_ports = cap_ports.clone();
    assert_eq!(
        adapter::add_adapter(&mut cap_ref, extra),
        Err(VaultError::InvalidInput)
    );
    assert_eq!(
        vm_add_adapter(
            &slice.bytecode,
            &mut cap_host(false),
            &mut cap_ports,
            extra,
            VM_GAS_BUDGET,
        ),
        Err(ErrorCode::UserAbort)
    );
    assert_eq!(cap_kv.borrow().entries, snap_kv);
    assert_eq!(cap_ports, snap_ports);
    assert_eq!(cap_view.morpho_snapshot(), cap_ref);

    // Removing index 10 frees a slot, allowing `extra` to append at index MAX_ADAPTERS - 1.
    let middle = adapter::adapter_at(&cap_ref, 10).expect("oracle middle");
    assert_eq!(
        vm_adapter_at(&slice.bytecode, &mut cap_host(true), 10)
            .expect("vm middle")
            .0,
        middle
    );
    adapter::remove_adapter(&mut cap_ref, middle).expect("oracle remove middle");
    vm_remove_adapter(
        &slice.bytecode,
        &mut cap_host(false),
        &mut cap_ports,
        middle,
        VM_GAS_BUDGET,
    )
    .expect("vm remove middle");
    assert_eq!(cap_view.morpho_snapshot(), cap_ref);
    assert_eq!(
        cap_view.get(&array_key(
            adapter::MODULE,
            "adapters",
            (MAX_ADAPTERS - 1) as u64
        )),
        None
    );

    adapter::add_adapter(&mut cap_ref, extra).expect("oracle add extra");
    vm_add_adapter(
        &slice.bytecode,
        &mut cap_host(false),
        &mut cap_ports,
        extra,
        VM_GAS_BUDGET,
    )
    .expect("vm add extra");
    assert_eq!(cap_view.morpho_snapshot(), cap_ref);
    assert_eq!(
        vm_adapter_at(
            &slice.bytecode,
            &mut cap_host(true),
            (MAX_ADAPTERS - 1) as u64
        )
        .expect("vm last")
        .0,
        extra
    );
}

#[test]
fn adapter_registry_get_set_and_membership_enforcement_match_oracle() {
    let slice = build_lowered_adapter_config_slice();
    let mut ref_store = MemoryStorage::new();
    let mut ref_registry = MockAdapterRegistry::new();

    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut ports = HostAdapterConfigPorts::new();
    let fresh_host = |view_mode: bool| {
        NearHost::new(
            TestNearBackend::new(kv.clone()),
            slice.program_id,
            view_mode,
        )
    };

    let a_in = addr(0x01);
    let a_out = addr(0x02);
    let unlisted = addr(0x03);

    for a in [a_in, a_out] {
        adapter::add_adapter(&mut ref_store, a).expect("oracle add");
        vm_add_adapter(
            &slice.bytecode,
            &mut fresh_host(false),
            &mut ports,
            a,
            VM_GAS_BUDGET,
        )
        .expect("vm add");
    }
    ref_registry.register(a_in);
    ref_registry.register(unlisted);
    ports.set_registry_member(&mut view, REGISTRY_ADDR, a_in, true);
    ports.set_registry_member(&mut view, REGISTRY_ADDR, unlisted, true);
    assert_eq!(ports.registry, ref_registry);

    // 1. Unlisted adapter fails `NotAdapter` without consulting registry.
    kv.borrow_mut().registry_reads = 0;
    assert_eq!(
        adapter::require_adapter_in_registry(&ref_store, &ref_registry, unlisted),
        Err(VaultError::NotAdapter)
    );
    assert_eq!(
        vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), unlisted),
        Err(ErrorCode::UserAbort)
    );
    assert_eq!(kv.borrow().registry_reads, 0);

    // 2. Registry zero (disabled): both allowlisted adapters pass with zero registry reads.
    assert_eq!(
        vm_adapter_registry(&slice.bytecode, &mut fresh_host(true))
            .expect("zero reg")
            .0,
        ZERO_ADDR
    );
    for a in [a_in, a_out] {
        assert_eq!(
            adapter::require_adapter_in_registry(&ref_store, &ref_registry, a),
            Ok(())
        );
        vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), a)
            .expect("passes when registry disabled");
    }
    assert_eq!(kv.borrow().registry_reads, 0);

    // 3. Configure non-zero registry: `a_in` passes (1 read), `a_out` fails (1 read), `unlisted` fails (0 reads).
    adapter::set_adapter_registry(&mut ref_store, REGISTRY_ADDR).expect("oracle set reg");
    vm_set_adapter_registry(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        REGISTRY_ADDR,
        VM_GAS_BUDGET,
    )
    .expect("vm set reg");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(ports.configured_registry, REGISTRY_ADDR);
    assert_eq!(
        kv.borrow().logs.last().cloned(),
        Some(expected_set_registry_log(REGISTRY_ADDR))
    );
    assert_eq!(
        vm_adapter_registry(&slice.bytecode, &mut fresh_host(true))
            .expect("nonzero reg")
            .0,
        REGISTRY_ADDR
    );

    kv.borrow_mut().registry_reads = 0;
    assert_eq!(
        adapter::require_adapter_in_registry(&ref_store, &ref_registry, a_in),
        Ok(())
    );
    vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), a_in)
        .expect("a_in passes in view mode");
    assert_eq!(kv.borrow().registry_reads, 1);

    assert_eq!(
        adapter::require_adapter_in_registry(&ref_store, &ref_registry, a_out),
        Err(VaultError::NotInAdapterRegistry)
    );
    assert_eq!(
        vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), a_out),
        Err(ErrorCode::UserAbort)
    );
    assert_eq!(kv.borrow().registry_reads, 2);

    assert_eq!(
        adapter::require_adapter_in_registry(&ref_store, &ref_registry, unlisted),
        Err(VaultError::NotAdapter)
    );
    assert_eq!(
        vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), unlisted),
        Err(ErrorCode::UserAbort)
    );
    assert_eq!(kv.borrow().registry_reads, 2);

    // 4. Toggle registry membership (`a_in` removed, `a_out` added) and verify parity.
    ref_registry.unregister(a_in);
    ref_registry.register(a_out);
    ports.set_registry_member(&mut view, REGISTRY_ADDR, a_in, false);
    ports.set_registry_member(&mut view, REGISTRY_ADDR, a_out, true);
    assert_eq!(ports.registry, ref_registry);
    assert!(ref_registry.is_in_registry(a_out));

    assert_eq!(
        adapter::require_adapter_in_registry(&ref_store, &ref_registry, a_in),
        Err(VaultError::NotInAdapterRegistry)
    );
    assert_eq!(
        vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), a_in),
        Err(ErrorCode::UserAbort)
    );
    assert_eq!(
        adapter::require_adapter_in_registry(&ref_store, &ref_registry, a_out),
        Ok(())
    );
    vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), a_out)
        .expect("a_out now registered");

    // 5. Clear registry back to zero -> gating disabled again with zero registry reads.
    adapter::set_adapter_registry(&mut ref_store, ZERO_ADDR).expect("oracle clear reg");
    vm_set_adapter_registry(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        ZERO_ADDR,
        VM_GAS_BUDGET,
    )
    .expect("vm clear reg");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(ports.configured_registry, ZERO_ADDR);

    let reads_before = kv.borrow().registry_reads;
    assert_eq!(
        adapter::require_adapter_in_registry(&ref_store, &ref_registry, a_in),
        Ok(())
    );
    vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), a_in)
        .expect("a_in passes once registry disabled");
    assert_eq!(kv.borrow().registry_reads, reads_before);
}

#[test]
fn force_deallocate_penalty_and_liquidity_config_bounds_match_oracle() {
    let slice = build_lowered_adapter_config_slice();
    let mut ref_store = MemoryStorage::new();
    let kv = Rc::new(RefCell::new(KvState::default()));
    let view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut ports = HostAdapterConfigPorts::new();
    let fresh_host = |view_mode: bool| {
        NearHost::new(
            TestNearBackend::new(kv.clone()),
            slice.program_id,
            view_mode,
        )
    };

    let a1 = addr(0x01);
    let a2 = addr(0x02);
    let unlisted = addr(0x77);
    let other = addr(0x88);

    // 1. Force-deallocate penalty: exact max, isolation, zero/unlisted adapter, reset to zero.
    adapter::set_force_deallocate_penalty(&mut ref_store, a1, MAX_FORCE_DEALLOCATE_PENALTY)
        .expect("oracle max penalty");
    vm_set_force_deallocate_penalty(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        a1,
        MAX_FORCE_DEALLOCATE_PENALTY,
        VM_GAS_BUDGET,
    )
    .expect("vm max penalty");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(
        kv.borrow().logs.last().cloned(),
        Some(expected_set_penalty_log(a1, MAX_FORCE_DEALLOCATE_PENALTY))
    );
    assert_eq!(
        vm_force_deallocate_penalty(&slice.bytecode, &mut fresh_host(true), a1)
            .expect("get a1")
            .0,
        MAX_FORCE_DEALLOCATE_PENALTY
    );
    assert_eq!(
        vm_force_deallocate_penalty(&slice.bytecode, &mut fresh_host(true), a2)
            .expect("get a2")
            .0,
        U256::ZERO
    );

    // Full-width U256 over-max rejections (`MAX + 1`, `2^64`, `2^128`, `2^192`, `U256::MAX`).
    let over_cases = [
        MAX_FORCE_DEALLOCATE_PENALTY
            .checked_add(U256::ONE)
            .expect("max+1"),
        u256_from_be_limbs([0, 0, 1, 0]),
        u256_from_be_limbs([0, 1, 0, 0]),
        u256_from_be_limbs([1, 0, 0, 0]),
        U256::MAX,
    ];
    let snap_kv = kv.borrow().entries.clone();
    let snap_ports = ports.clone();
    for bad_penalty in over_cases {
        assert_eq!(
            adapter::set_force_deallocate_penalty(&mut ref_store, a1, bad_penalty),
            Err(VaultError::PenaltyTooHigh)
        );
        assert_eq!(
            vm_set_force_deallocate_penalty(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a1,
                bad_penalty,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_kv);
        assert_eq!(ports, snap_ports);
    }

    // Reset to zero + set on zero address (mirrors VaultV2.sol).
    adapter::set_force_deallocate_penalty(&mut ref_store, a1, U256::ZERO).expect("oracle reset");
    vm_set_force_deallocate_penalty(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        a1,
        U256::ZERO,
        VM_GAS_BUDGET,
    )
    .expect("vm reset");
    let mid = U256::from_u64(5_000_000_000_000_000);
    adapter::set_force_deallocate_penalty(&mut ref_store, ZERO_ADDR, mid).expect("oracle zero mid");
    vm_set_force_deallocate_penalty(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        ZERO_ADDR,
        mid,
        VM_GAS_BUDGET,
    )
    .expect("vm zero mid");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(
        vm_force_deallocate_penalty(&slice.bytecode, &mut fresh_host(true), ZERO_ADDR)
            .expect("get zero")
            .0,
        mid
    );

    // 2. Liquidity adapter & data: unlisted adapter allowed even with non-zero registry.
    adapter::set_adapter_registry(&mut ref_store, REGISTRY_ADDR).expect("oracle reg");
    vm_set_adapter_registry(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        REGISTRY_ADDR,
        VM_GAS_BUDGET,
    )
    .expect("vm reg");

    let payload = b"market-params-v1";
    adapter::set_liquidity_adapter_and_data(&mut ref_store, unlisted, payload)
        .expect("oracle set liq");
    vm_set_liquidity_adapter_and_data(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        unlisted,
        payload,
        VM_GAS_BUDGET,
    )
    .expect("vm set liq");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(
        kv.borrow().logs.last().cloned(),
        Some(expected_set_liquidity_log(unlisted, payload.len() as u32))
    );
    assert_eq!(
        vm_liquidity_adapter(&slice.bytecode, &mut fresh_host(true))
            .expect("get liq adp")
            .0,
        unlisted
    );
    assert_eq!(
        vm_liquidity_data(&slice.bytecode, &mut fresh_host(true))
            .expect("get liq data")
            .0,
        payload.to_vec()
    );

    // Exact `MAX_ACTION_BYTES` (2048B) payload succeeds and round-trips byte-for-byte.
    let mut exact_max = vec![0u8; MAX_ACTION_BYTES];
    for (idx, slot) in exact_max.iter_mut().enumerate() {
        *slot = ((idx * 31 + 7) & 0xFF) as u8;
    }
    adapter::set_liquidity_adapter_and_data(&mut ref_store, other, &exact_max)
        .expect("oracle max liq");
    vm_set_liquidity_adapter_and_data(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        other,
        &exact_max,
        VM_GAS_BUDGET,
    )
    .expect("vm max liq");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(
        vm_liquidity_adapter(&slice.bytecode, &mut fresh_host(true))
            .expect("get other")
            .0,
        other
    );
    assert_eq!(
        vm_liquidity_data(&slice.bytecode, &mut fresh_host(true))
            .expect("get exact max")
            .0,
        exact_max
    );

    // Oversize payloads (`MAX_ACTION_BYTES + 1` and `4096`) reject atomically without mutating adapter or data.
    let snap_liq_kv = kv.borrow().entries.clone();
    let snap_liq_ports = ports.clone();
    for bad_len in [MAX_ACTION_BYTES + 1, 4096] {
        let oversize = vec![0xCD; bad_len];
        assert_eq!(
            adapter::set_liquidity_adapter_and_data(&mut ref_store, unlisted, &oversize),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            vm_set_liquidity_adapter_and_data(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                unlisted,
                &oversize,
                VM_GAS_BUDGET,
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap_liq_kv);
        assert_eq!(ports, snap_liq_ports);
    }

    // Clearing back to `ZERO_ADDR` and empty `b""` payload succeeds and matches storage byte-for-byte.
    adapter::set_liquidity_adapter_and_data(&mut ref_store, ZERO_ADDR, b"")
        .expect("oracle clear liq");
    vm_set_liquidity_adapter_and_data(
        &slice.bytecode,
        &mut fresh_host(false),
        &mut ports,
        ZERO_ADDR,
        b"",
        VM_GAS_BUDGET,
    )
    .expect("vm clear liq");
    assert_eq!(view.morpho_snapshot(), ref_store);
    assert_eq!(
        vm_liquidity_adapter(&slice.bytecode, &mut fresh_host(true))
            .expect("cleared adp")
            .0,
        ZERO_ADDR
    );
    assert!(vm_liquidity_data(&slice.bytecode, &mut fresh_host(true))
        .expect("cleared data")
        .0
        .is_empty());
}

#[test]
fn hostile_paths_corrupt_storage_oog_view_mode_and_atomic_rollback() {
    let slice = build_lowered_adapter_config_slice();

    // Case 1: Duplicate add, missing remove (empty & non-empty), double remove -> zero mutation.
    {
        let mut ref_store = MemoryStorage::new();
        let kv = Rc::new(RefCell::new(KvState::default()));
        let view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut ports = HostAdapterConfigPorts::new();
        let fresh_host =
            || NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let a1 = addr(0x11);
        let missing = addr(0x22);

        let snap0 = kv.borrow().entries.clone();
        let ports0 = ports.clone();
        assert_eq!(
            adapter::remove_adapter(&mut ref_store, missing),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(
            vm_remove_adapter(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                missing,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap0);
        assert_eq!(ports, ports0);

        adapter::add_adapter(&mut ref_store, a1).expect("oracle add");
        vm_add_adapter(
            &slice.bytecode,
            &mut fresh_host(),
            &mut ports,
            a1,
            VM_GAS_BUDGET,
        )
        .expect("vm add");
        let snap1 = kv.borrow().entries.clone();
        let ports1 = ports.clone();
        let logs1 = kv.borrow().logs.clone();

        assert_eq!(
            adapter::add_adapter(&mut ref_store, a1),
            Err(VaultError::InvalidInput)
        );
        assert_eq!(
            vm_add_adapter(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                a1,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(
            adapter::remove_adapter(&mut ref_store, missing),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(
            vm_remove_adapter(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                missing,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap1);
        assert_eq!(ports, ports1);
        assert_eq!(kv.borrow().logs, logs1);
        assert_eq!(view.morpho_snapshot(), ref_store);

        adapter::remove_adapter(&mut ref_store, a1).expect("oracle rm");
        vm_remove_adapter(
            &slice.bytecode,
            &mut fresh_host(),
            &mut ports,
            a1,
            VM_GAS_BUDGET,
        )
        .expect("vm rm");
        let snap2 = kv.borrow().entries.clone();
        let ports2 = ports.clone();
        assert_eq!(
            adapter::remove_adapter(&mut ref_store, a1),
            Err(VaultError::NotAdapter)
        );
        assert_eq!(
            vm_remove_adapter(
                &slice.bytecode,
                &mut fresh_host(),
                &mut ports,
                a1,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().entries, snap2);
        assert_eq!(ports, ports2);
        assert_eq!(view.morpho_snapshot(), ref_store);
    }

    // Case 2: Malformed input lengths across all 13 entrypoints -> UserAbort, zero mutation.
    {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let bad_cases: &[(u32, &[u8])] = &[
            (FN_ADAPTERS_LEN_IDX, &[1]),
            (FN_ADAPTER_AT_IDX, &[1; 7]),
            (FN_ADAPTER_AT_IDX, &[1; 9]),
            (FN_IS_ADAPTER_IDX, &[1; 19]),
            (FN_ADD_ADAPTER_IDX, &[1; 21]),
            (FN_REMOVE_ADAPTER_IDX, &[]),
            (FN_ADAPTER_REGISTRY_IDX, &[1]),
            (FN_SET_ADAPTER_REGISTRY_IDX, &[1; 19]),
            (FN_REQUIRE_ADAPTER_IN_REGISTRY_IDX, &[1; 21]),
            (FN_FORCE_DEALLOCATE_PENALTY_IDX, &[1; 10]),
            (FN_SET_FORCE_DEALLOCATE_PENALTY_IDX, &[1; 51]),
            (FN_SET_FORCE_DEALLOCATE_PENALTY_IDX, &[1; 53]),
            (FN_LIQUIDITY_ADAPTER_IDX, &[1]),
            (FN_LIQUIDITY_DATA_IDX, &[1]),
            (FN_SET_LIQUIDITY_ADAPTER_AND_DATA_IDX, &[1; 19]),
        ];
        for &(entry_fn, bad_in) in bad_cases {
            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            assert_eq!(
                run_vm_raw_entry(&slice.bytecode, &mut host, entry_fn, bad_in, VM_GAS_BUDGET),
                Err(ErrorCode::UserAbort)
            );
            assert!(kv.borrow().entries.is_empty());
            assert!(kv.borrow().logs.is_empty());
        }
    }

    // Case 3: Corrupt storage values match oracle total-getter fallback vs fallible StorageFailure.
    {
        let a1 = addr(0x10);
        let mut ref_store = MemoryStorage::new();
        let mut ref_reg = MockAdapterRegistry::new();
        ref_reg.register(a1);

        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut ports = HostAdapterConfigPorts::new();
        ports.set_registry_member(&mut view, REGISTRY_ADDR, a1, true);
        let fresh_host =
            |vm_ro: bool| NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, vm_ro);

        // 3a: Corrupt `adapters_len` (`[0u8; 3]`).
        let k_len = scalar_key(adapter::MODULE, "adapters_len");
        ref_store.put(&k_len, &[0u8; 3]);
        view.put(&k_len, &[0u8; 3]);
        assert_eq!(adapter::adapters_len(&ref_store), 0);
        assert_eq!(
            vm_adapters_len(&slice.bytecode, &mut fresh_host(true))
                .expect("total len")
                .0,
            0
        );
        assert_eq!(
            adapter::adapter_at(&ref_store, 0),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            vm_adapter_at(&slice.bytecode, &mut fresh_host(true), 0),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(
            adapter::add_adapter(&mut ref_store, a1),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            vm_add_adapter(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a1,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::UserAbort)
        );

        // 3b: Corrupt `is_adapter[a1] = [0x02]` -> total false, fallible StorageFailure with 0 registry reads.
        ref_store.del(&k_len);
        view.del(&k_len);
        let k_flag = map_key(adapter::MODULE, "is_adapter", &a1);
        ref_store.put(&k_flag, &[0x02]);
        view.put(&k_flag, &[0x02]);
        assert!(!adapter::is_adapter(&ref_store, a1));
        assert!(
            !vm_is_adapter(&slice.bytecode, &mut fresh_host(true), a1)
                .expect("total is_adapter")
                .0
        );
        kv.borrow_mut().registry_reads = 0;
        assert_eq!(
            adapter::require_adapter_in_registry(&ref_store, &ref_reg, a1),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), a1),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().registry_reads, 0);

        // 3c: Corrupt `adapter_registry` (19 bytes) -> total ZERO_ADDR, fallible StorageFailure with 0 registry reads.
        ref_store.put(&k_flag, &[1]);
        view.put(&k_flag, &[1]);
        let k_reg = scalar_key(adapter::MODULE, "adapter_registry");
        ref_store.put(&k_reg, &[0xEE; 19]);
        view.put(&k_reg, &[0xEE; 19]);
        assert_eq!(adapter::adapter_registry(&ref_store), ZERO_ADDR);
        assert_eq!(
            vm_adapter_registry(&slice.bytecode, &mut fresh_host(true))
                .expect("total reg")
                .0,
            ZERO_ADDR
        );
        assert_eq!(
            adapter::require_adapter_in_registry(&ref_store, &ref_reg, a1),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), a1),
            Err(ErrorCode::UserAbort)
        );
        assert_eq!(kv.borrow().registry_reads, 0);

        // 3d: Inconsistent allowlist (`is_adapter[a1] == true` but `adapters_len == 0`) -> remove_adapter aborts cleanly.
        assert_eq!(
            adapter::remove_adapter(&mut ref_store, a1),
            Err(VaultError::StorageFailure)
        );
        assert_eq!(
            vm_remove_adapter(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a1,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::UserAbort)
        );

        // 3e: Corrupt `force_deallocate_penalty[a1]` (17 bytes) -> total getter returns U256::ZERO.
        let k_pen = map_key(adapter::MODULE, "force_deallocate_penalty", &a1);
        ref_store.put(&k_pen, &[0xFF; 17]);
        view.put(&k_pen, &[0xFF; 17]);
        assert_eq!(
            adapter::force_deallocate_penalty(&ref_store, a1),
            U256::ZERO
        );
        assert_eq!(
            vm_force_deallocate_penalty(&slice.bytecode, &mut fresh_host(true), a1)
                .expect("total penalty")
                .0,
            U256::ZERO
        );
    }

    // Case 4: Atomic rollback on OutOfGas, host port commit failure, storage write/remove commit failure,
    //         and `view_mode = true` `ReadOnlyMode` (503) enforcement.
    {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut ports = HostAdapterConfigPorts::new();
        let fresh_host =
            |vm_ro: bool| NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, vm_ro);

        let a1 = addr(0x01);
        let a2 = addr(0x02);
        let a3 = addr(0x03);
        ports.set_registry_member(&mut view, REGISTRY_ADDR, a1, true);
        vm_add_adapter(
            &slice.bytecode,
            &mut fresh_host(false),
            &mut ports,
            a1,
            VM_GAS_BUDGET,
        )
        .expect("seed a1");
        vm_add_adapter(
            &slice.bytecode,
            &mut fresh_host(false),
            &mut ports,
            a2,
            VM_GAS_BUDGET,
        )
        .expect("seed a2");
        vm_set_adapter_registry(
            &slice.bytecode,
            &mut fresh_host(false),
            &mut ports,
            REGISTRY_ADDR,
            VM_GAS_BUDGET,
        )
        .expect("seed reg");
        vm_set_force_deallocate_penalty(
            &slice.bytecode,
            &mut fresh_host(false),
            &mut ports,
            a1,
            U256::from_u64(1_000),
            VM_GAS_BUDGET,
        )
        .expect("seed penalty");
        vm_set_liquidity_adapter_and_data(
            &slice.bytecode,
            &mut fresh_host(false),
            &mut ports,
            a1,
            b"seed-liq",
            VM_GAS_BUDGET,
        )
        .expect("seed liq");
        kv.borrow_mut().logs.clear();

        let snap_entries = kv.borrow().entries.clone();
        let snap_ports = ports.clone();

        // 4a: Tight OutOfGas across all 5 mutators rolls back KV, ports, and logs.
        assert_eq!(
            vm_add_adapter(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a3,
                40_000
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(
            vm_remove_adapter(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a1,
                40_000
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(
            vm_set_adapter_registry(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                ZERO_ADDR,
                20_000
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(
            vm_set_force_deallocate_penalty(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a1,
                U256::from_u64(500),
                20_000,
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(
            vm_set_liquidity_adapter_and_data(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a2,
                b"oog-data",
                20_000,
            ),
            Err(ErrorCode::OutOfGas)
        );
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(ports, snap_ports);
        assert!(kv.borrow().logs.is_empty());

        // 4b: Host port commit failure (`HostError`) after VM succeeds rolls back VM storage + logs + ports.
        ports.fail_port_commit = true;
        let snap_ports_fail = ports.clone();
        assert_eq!(
            vm_add_adapter(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a3,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::HostError)
        );
        assert_eq!(
            vm_remove_adapter(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a1,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::HostError)
        );
        assert_eq!(
            vm_set_adapter_registry(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                ZERO_ADDR,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::HostError)
        );
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(ports, snap_ports_fail);
        assert!(kv.borrow().logs.is_empty());
        ports.fail_port_commit = false;

        // 4c: Host storage write commit failure (`StorageFault`) rolls back VM storage + ports + logs.
        kv.borrow_mut().fail_storage_writes = true;
        assert_eq!(
            vm_add_adapter(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a3,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::StorageFault)
        );
        assert_eq!(
            vm_set_adapter_registry(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                ZERO_ADDR,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::StorageFault)
        );
        assert_eq!(
            vm_set_force_deallocate_penalty(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a1,
                U256::from_u64(9_999),
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::StorageFault)
        );
        assert_eq!(
            vm_set_liquidity_adapter_and_data(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a2,
                b"should-rollback",
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::StorageFault)
        );
        kv.borrow_mut().fail_storage_writes = false;
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(ports, snap_ports);
        assert!(kv.borrow().logs.is_empty());

        // 4d: Host storage remove commit failure (`StorageFault`) on tail `remove_adapter(a2)`
        //     (where `STORAGE_REMOVE` is the first pending change) rolls back ports + KV + logs.
        kv.borrow_mut().fail_storage_removes = true;
        assert_eq!(
            vm_remove_adapter(
                &slice.bytecode,
                &mut fresh_host(false),
                &mut ports,
                a2,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::StorageFault)
        );
        kv.borrow_mut().fail_storage_removes = false;
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(ports, snap_ports);
        assert!(kv.borrow().logs.is_empty());

        // 4e: View-mode (`view_mode = true`) enforcement:
        //     all 8 view entrypoints succeed, all 5 mutating entrypoints trap `ReadOnlyMode` (503).
        assert_eq!(
            vm_adapters_len(&slice.bytecode, &mut fresh_host(true))
                .expect("view len")
                .0,
            2
        );
        assert_eq!(
            vm_adapter_at(&slice.bytecode, &mut fresh_host(true), 0)
                .expect("view at")
                .0,
            a1
        );
        assert!(
            vm_is_adapter(&slice.bytecode, &mut fresh_host(true), a1)
                .expect("view is")
                .0
        );
        assert_eq!(
            vm_adapter_registry(&slice.bytecode, &mut fresh_host(true))
                .expect("view reg")
                .0,
            REGISTRY_ADDR
        );
        vm_require_adapter_in_registry(&slice.bytecode, &mut fresh_host(true), a1)
            .expect("view require_in_registry");
        assert_eq!(
            vm_force_deallocate_penalty(&slice.bytecode, &mut fresh_host(true), a1)
                .expect("view penalty")
                .0,
            U256::from_u64(1_000)
        );
        assert_eq!(
            vm_liquidity_adapter(&slice.bytecode, &mut fresh_host(true))
                .expect("view liq adp")
                .0,
            a1
        );
        assert_eq!(
            vm_liquidity_data(&slice.bytecode, &mut fresh_host(true))
                .expect("view liq data")
                .0,
            b"seed-liq".to_vec()
        );

        assert_eq!(
            run_vm_raw_entry(
                &slice.bytecode,
                &mut fresh_host(true),
                FN_ADD_ADAPTER_IDX,
                &a3,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::ReadOnlyMode)
        );
        assert_eq!(
            run_vm_raw_entry(
                &slice.bytecode,
                &mut fresh_host(true),
                FN_REMOVE_ADAPTER_IDX,
                &a2,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::ReadOnlyMode)
        );
        assert_eq!(
            run_vm_raw_entry(
                &slice.bytecode,
                &mut fresh_host(true),
                FN_SET_ADAPTER_REGISTRY_IDX,
                &ZERO_ADDR,
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::ReadOnlyMode)
        );
        assert_eq!(
            run_vm_raw_entry(
                &slice.bytecode,
                &mut fresh_host(true),
                FN_SET_FORCE_DEALLOCATE_PENALTY_IDX,
                &encode_penalty_input(a1, U256::ZERO),
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::ReadOnlyMode)
        );
        assert_eq!(
            run_vm_raw_entry(
                &slice.bytecode,
                &mut fresh_host(true),
                FN_SET_LIQUIDITY_ADAPTER_AND_DATA_IDX,
                &encode_liquidity_input(a2, b"x"),
                VM_GAS_BUDGET
            ),
            Err(ErrorCode::ReadOnlyMode)
        );
    }
}

#[test]
fn deterministic_cold_and_warm_gas_measurements_match_schedule() {
    let slice = build_lowered_adapter_config_slice();
    let a1 = addr(0x01);
    let a2 = addr(0x02);
    let a3 = addr(0x03);
    let a4 = addr(0x04);
    let pen_val = MAX_FORCE_DEALLOCATE_PENALTY;
    let max_liq_payload = vec![0x5A; MAX_ACTION_BYTES];

    // Seed baseline state: allowlist [a1, a2, a3, a4], non-zero registry with a1 registered,
    // penalty on a1, and max-size liquidity payload.
    let base_kv = Rc::new(RefCell::new(KvState::default()));
    let mut base_view = NamespacedKvView::new(base_kv.clone(), slice.program_id);
    let mut base_ports = HostAdapterConfigPorts::new();
    let base_host = || {
        NearHost::new(
            TestNearBackend::new(base_kv.clone()),
            slice.program_id,
            false,
        )
    };
    for a in [a1, a2, a3, a4] {
        vm_add_adapter(
            &slice.bytecode,
            &mut base_host(),
            &mut base_ports,
            a,
            VM_GAS_BUDGET,
        )
        .expect("seed allowlist");
    }
    base_ports.set_registry_member(&mut base_view, REGISTRY_ADDR, a1, true);
    let set_reg_gas = vm_set_adapter_registry(
        &slice.bytecode,
        &mut base_host(),
        &mut base_ports,
        REGISTRY_ADDR,
        VM_GAS_BUDGET,
    )
    .expect("seed registry");
    let set_penalty_gas = vm_set_force_deallocate_penalty(
        &slice.bytecode,
        &mut base_host(),
        &mut base_ports,
        a1,
        pen_val,
        VM_GAS_BUDGET,
    )
    .expect("seed penalty");
    let set_liq_empty_gas = vm_set_liquidity_adapter_and_data(
        &slice.bytecode,
        &mut base_host(),
        &mut base_ports,
        ZERO_ADDR,
        b"",
        VM_GAS_BUDGET,
    )
    .expect("seed empty liq");
    let set_liq_max_gas = vm_set_liquidity_adapter_and_data(
        &slice.bytecode,
        &mut base_host(),
        &mut base_ports,
        a1,
        &max_liq_payload,
        VM_GAS_BUDGET,
    )
    .expect("seed max liq");
    let base_entries = base_kv.borrow().entries.clone();

    // 1. Cold vs warm `remove_adapter(a2)` (middle swap-remove of idx 1 from 4-element allowlist).
    let rm_cold_kv = Rc::new(RefCell::new(KvState {
        entries: base_entries.clone(),
        ..Default::default()
    }));
    let mut rm_cold_ports = base_ports.clone();
    let mut rm_cold_host = NearHost::new(
        TestNearBackend::new(rm_cold_kv.clone()),
        slice.program_id,
        false,
    );
    let remove_cold_gas = vm_remove_adapter(
        &slice.bytecode,
        &mut rm_cold_host,
        &mut rm_cold_ports,
        a2,
        VM_GAS_BUDGET,
    )
    .expect("cold remove");

    // Repeat cold remove on a fresh host to verify exact determinism.
    let rm_repeat_kv = Rc::new(RefCell::new(KvState {
        entries: base_entries.clone(),
        ..Default::default()
    }));
    let mut rm_repeat_ports = base_ports.clone();
    let mut rm_repeat_host = NearHost::new(
        TestNearBackend::new(rm_repeat_kv.clone()),
        slice.program_id,
        false,
    );
    let remove_cold_gas_2 = vm_remove_adapter(
        &slice.bytecode,
        &mut rm_repeat_host,
        &mut rm_repeat_ports,
        a2,
        VM_GAS_BUDGET,
    )
    .expect("repeat cold remove");
    assert_eq!(remove_cold_gas_2, remove_cold_gas);

    // Warm the exact 5 keys read by `remove_adapter(a2)` using lowered view entrypoints.
    let rm_warm_kv = Rc::new(RefCell::new(KvState {
        entries: base_entries.clone(),
        ..Default::default()
    }));
    let mut rm_warm_ports = base_ports.clone();
    let mut rm_warm_host = NearHost::new(
        TestNearBackend::new(rm_warm_kv.clone()),
        slice.program_id,
        false,
    );
    assert!(
        vm_is_adapter(&slice.bytecode, &mut rm_warm_host, a2)
            .expect("warm is")
            .0
    );
    assert_eq!(
        vm_adapter_at(&slice.bytecode, &mut rm_warm_host, 0)
            .expect("warm 0")
            .0,
        a1
    );
    assert_eq!(
        vm_adapter_at(&slice.bytecode, &mut rm_warm_host, 1)
            .expect("warm 1")
            .0,
        a2
    );
    assert_eq!(
        vm_adapter_at(&slice.bytecode, &mut rm_warm_host, 3)
            .expect("warm 3")
            .0,
        a4
    );
    let remove_warm_gas = vm_remove_adapter(
        &slice.bytecode,
        &mut rm_warm_host,
        &mut rm_warm_ports,
        a2,
        VM_GAS_BUDGET,
    )
    .expect("warm remove");
    assert_eq!(rm_warm_kv.borrow().entries, rm_cold_kv.borrow().entries);
    let post_remove_entries = rm_cold_kv.borrow().entries.clone();

    // 2. Cold vs warm `add_adapter(a2)` (re-add where `is_adapter[a2] == [0]` and `adapters_len` are both present).
    let add_cold_kv = Rc::new(RefCell::new(KvState {
        entries: post_remove_entries.clone(),
        ..Default::default()
    }));
    let mut add_cold_ports = rm_cold_ports.clone();
    let mut add_cold_host = NearHost::new(
        TestNearBackend::new(add_cold_kv.clone()),
        slice.program_id,
        false,
    );
    let add_cold_gas = vm_add_adapter(
        &slice.bytecode,
        &mut add_cold_host,
        &mut add_cold_ports,
        a2,
        VM_GAS_BUDGET,
    )
    .expect("cold re-add");

    let add_warm_kv = Rc::new(RefCell::new(KvState {
        entries: post_remove_entries,
        ..Default::default()
    }));
    let mut add_warm_ports = rm_cold_ports.clone();
    let mut add_warm_host = NearHost::new(
        TestNearBackend::new(add_warm_kv.clone()),
        slice.program_id,
        false,
    );
    assert!(
        !vm_is_adapter(&slice.bytecode, &mut add_warm_host, a2)
            .expect("warm is false")
            .0
    );
    assert_eq!(
        vm_adapters_len(&slice.bytecode, &mut add_warm_host)
            .expect("warm len")
            .0,
        3
    );
    let add_warm_gas = vm_add_adapter(
        &slice.bytecode,
        &mut add_warm_host,
        &mut add_warm_ports,
        a2,
        VM_GAS_BUDGET,
    )
    .expect("warm re-add");
    assert_eq!(add_warm_kv.borrow().entries, add_cold_kv.borrow().entries);

    // 3. Cold vs warm `require_adapter_in_registry(a1)` (3 present keys on same NearHost).
    let req_kv = Rc::new(RefCell::new(KvState {
        entries: base_entries.clone(),
        ..Default::default()
    }));
    let mut req_host = NearHost::new(TestNearBackend::new(req_kv), slice.program_id, true);
    let require_reg_cold_gas = vm_require_adapter_in_registry(&slice.bytecode, &mut req_host, a1)
        .expect("cold require reg");
    let require_reg_warm_gas = vm_require_adapter_in_registry(&slice.bytecode, &mut req_host, a1)
        .expect("warm require reg");

    // 4. Cold vs warm `force_deallocate_penalty(a1)` (1 present 32B key).
    let pen_kv = Rc::new(RefCell::new(KvState {
        entries: base_entries.clone(),
        ..Default::default()
    }));
    let mut pen_host = NearHost::new(TestNearBackend::new(pen_kv), slice.program_id, true);
    let (p1, penalty_get_cold_gas) =
        vm_force_deallocate_penalty(&slice.bytecode, &mut pen_host, a1).expect("cold penalty");
    let (p2, penalty_get_warm_gas) =
        vm_force_deallocate_penalty(&slice.bytecode, &mut pen_host, a1).expect("warm penalty");
    assert_eq!(p1, pen_val);
    assert_eq!(p2, pen_val);

    // 5. Cold vs warm `liquidity_data()` (1 present 2048B key).
    let liq_kv = Rc::new(RefCell::new(KvState {
        entries: base_entries,
        ..Default::default()
    }));
    let mut liq_host = NearHost::new(TestNearBackend::new(liq_kv), slice.program_id, true);
    let (d1, liq_data_cold_gas) =
        vm_liquidity_data(&slice.bytecode, &mut liq_host).expect("cold liq data");
    let (d2, liq_data_warm_gas) =
        vm_liquidity_data(&slice.bytecode, &mut liq_host).expect("warm liq data");
    assert_eq!(d1, max_liq_payload);
    assert_eq!(d2, max_liq_payload);

    // Analytical `gas-v1` cold-vs-warm storage read delta proofs.
    let len_is_adapter = map_key(adapter::MODULE, "is_adapter", &a2).len();
    let len_adapters_len = scalar_key(adapter::MODULE, "adapters_len").len();
    let len_slot = array_key(adapter::MODULE, "adapters", 0).len();
    let len_registry = scalar_key(adapter::MODULE, "adapter_registry").len();
    let len_mreg = mock_registry_key(REGISTRY_ADDR, a1).len();
    let len_penalty = map_key(adapter::MODULE, "force_deallocate_penalty", &a1).len();
    let len_liq_data = scalar_key(adapter::MODULE, "liquidity_data").len();

    let expected_add_delta =
        expected_cold_vs_warm_delta(&[(len_is_adapter, 1), (len_adapters_len, 8)]);
    let expected_remove_delta = expected_cold_vs_warm_delta(&[
        (len_is_adapter, 1),
        (len_adapters_len, 8),
        (len_slot, 20),
        (len_slot, 20),
        (len_slot, 20),
    ]);
    let expected_req_delta =
        expected_cold_vs_warm_delta(&[(len_is_adapter, 1), (len_registry, 20), (len_mreg, 1)]);
    let expected_penalty_delta = expected_cold_vs_warm_delta(&[(len_penalty, 32)]);
    let expected_liq_delta =
        expected_cold_vs_warm_delta(&[(len_liq_data, MAX_ACTION_BYTES as u64)]);

    std::println!(
        "MORPHO_ADAPTER_CONFIG_U256_SLICE_METRICS: rvm_bytes={} funcs={} code_bytes={} statics={} exports={}",
        slice.bytecode.len(),
        slice.function_count,
        slice.code_bytes,
        slice.static_count,
        slice.export_count,
    );
    std::println!(
        "MORPHO_ADAPTER_CONFIG_U256_GAS_MEASUREMENTS: add_cold={} add_warm={} add_delta={} remove_cold={} remove_warm={} remove_delta={} require_reg_cold={} require_reg_warm={} require_reg_delta={} penalty_get_cold={} penalty_get_warm={} penalty_get_delta={} liq_data_cold={} liq_data_warm={} liq_data_delta={} set_reg={} set_penalty={} set_liq_empty={} set_liq_max={}",
        add_cold_gas,
        add_warm_gas,
        expected_add_delta,
        remove_cold_gas,
        remove_warm_gas,
        expected_remove_delta,
        require_reg_cold_gas,
        require_reg_warm_gas,
        expected_req_delta,
        penalty_get_cold_gas,
        penalty_get_warm_gas,
        expected_penalty_delta,
        liq_data_cold_gas,
        liq_data_warm_gas,
        expected_liq_delta,
        set_reg_gas,
        set_penalty_gas,
        set_liq_empty_gas,
        set_liq_max_gas,
    );

    assert_eq!(slice.bytecode.len(), PINNED_RVM_BYTES);
    assert_eq!(slice.code_bytes, PINNED_CODE_BYTES);
    assert!(add_warm_gas < add_cold_gas);
    assert!(remove_warm_gas < remove_cold_gas);
    assert!(require_reg_warm_gas < require_reg_cold_gas);
    assert!(penalty_get_warm_gas < penalty_get_cold_gas);
    assert!(liq_data_warm_gas < liq_data_cold_gas);
    assert!(set_liq_empty_gas < set_liq_max_gas);

    assert_eq!(add_cold_gas - add_warm_gas, expected_add_delta);
    assert_eq!(remove_cold_gas - remove_warm_gas, expected_remove_delta);
    assert_eq!(
        require_reg_cold_gas - require_reg_warm_gas,
        expected_req_delta
    );
    assert_eq!(
        penalty_get_cold_gas - penalty_get_warm_gas,
        expected_penalty_delta
    );
    assert_eq!(liq_data_cold_gas - liq_data_warm_gas, expected_liq_delta);

    assert_eq!(add_cold_gas, PINNED_ADD_COLD_GAS);
    assert_eq!(add_warm_gas, PINNED_ADD_WARM_GAS);
    assert_eq!(expected_add_delta, PINNED_ADD_DELTA_GAS);
    assert_eq!(remove_cold_gas, PINNED_REMOVE_COLD_GAS);
    assert_eq!(remove_warm_gas, PINNED_REMOVE_WARM_GAS);
    assert_eq!(expected_remove_delta, PINNED_REMOVE_DELTA_GAS);
    assert_eq!(require_reg_cold_gas, PINNED_REQUIRE_REG_COLD_GAS);
    assert_eq!(require_reg_warm_gas, PINNED_REQUIRE_REG_WARM_GAS);
    assert_eq!(expected_req_delta, PINNED_REQUIRE_REG_DELTA_GAS);
    assert_eq!(penalty_get_cold_gas, PINNED_PENALTY_GET_COLD_GAS);
    assert_eq!(penalty_get_warm_gas, PINNED_PENALTY_GET_WARM_GAS);
    assert_eq!(expected_penalty_delta, PINNED_PENALTY_GET_DELTA_GAS);
    assert_eq!(liq_data_cold_gas, PINNED_LIQ_DATA_COLD_GAS);
    assert_eq!(liq_data_warm_gas, PINNED_LIQ_DATA_WARM_GAS);
    assert_eq!(expected_liq_delta, PINNED_LIQ_DATA_DELTA_GAS);
    assert_eq!(set_reg_gas, PINNED_SET_REG_GAS);
    assert_eq!(set_penalty_gas, PINNED_SET_PENALTY_GAS);
    assert_eq!(set_liq_empty_gas, PINNED_SET_LIQ_EMPTY_GAS);
    assert_eq!(set_liq_max_gas, PINNED_SET_LIQ_MAX_GAS);

    // Exact boundary OutOfGas (`cold - 1`) proves tight gas accounting on `add_adapter` and `remove_adapter`.
    let oog_kv = Rc::new(RefCell::new(KvState {
        entries: base_kv.borrow().entries.clone(),
        ..Default::default()
    }));
    let mut oog_ports = base_ports.clone();
    let oog_snap = oog_kv.borrow().entries.clone();
    let mut oog_host = NearHost::new(
        TestNearBackend::new(oog_kv.clone()),
        slice.program_id,
        false,
    );
    assert_eq!(
        vm_remove_adapter(
            &slice.bytecode,
            &mut oog_host,
            &mut oog_ports,
            a2,
            remove_cold_gas - 1,
        ),
        Err(ErrorCode::OutOfGas)
    );
    assert_eq!(oog_kv.borrow().entries, oog_snap);
    assert_eq!(oog_ports, base_ports);
}

#[path = "support/morpho_install.rs"]
mod morpho_install;

pub(crate) fn fixture() -> (Vec<u8>, usize) {
    (build_lowered_adapter_config_slice().bytecode, 13)
}

#[test]
fn independent_state_install_and_reload() {
    let (code, exports) = fixture();
    let manifest = morpho_install::manifest_for(&code, exports)
        .encode()
        .unwrap();
    morpho_install::round_trip(&code, &manifest, exports);
}
