//! Full-width `U256` lowered MIR/`.rvm` Morpho Vault V2 deposit/withdraw
//! integration test using the `MULDIV256` precompile syscall (ID 11).
//!
//! # What this test exercises
//!
//! - Constructs a deterministic MIR program (`rattle_mir_lower::mir`) covering
//!   full 256-bit `U256` ERC-4626 deposit and withdraw accounting over the exact
//!   `rattle-morpho-v2` storage keys and 32-byte big-endian `U256` value layout:
//!   - `fees::total_assets` (`scalar_key("fees", "total_assets")`)
//!   - `share_token::total_supply` (`scalar_key("share_token", "total_supply")`)
//!   - `share_token::balance_of` (`map_key("share_token", "balance_of", &ALICE_ADDR)`)
//!   - `erc4626::virtual_shares` (`scalar_key("erc4626", "virtual_shares")`)
//! - Implements 4-limb (64-bit x 4) checked `U256` addition (carry propagation +
//!   `ErrorCode::Overflow` 207 trap on 256-bit overflow), 4-limb checked
//!   subtraction (borrow propagation + `UserAbort` 204), 4-limb unsigned `<`
//!   comparison, and 32-byte big-endian <-> native 4-limb conversion in MIR.
//! - Uses `MULDIV256` (syscall ID 11) for exact 512-bit intermediate
//!   `floor(assets * (total_supply + virtual_shares) / (total_assets + 1))`
//!   (deposit, `round_up = 0`) and `ceil(...)` (withdraw, `round_up = 1`),
//!   aborting (`UserAbort` 204) on precompile status `1` (division by zero) or
//!   `2` (quotient overflow).
//! - Uses raw-bytes entry (`Interpreter::new_with_entry`) with the canonical v1
//!   external entry signature `(input_ptr: u32, input_len: u32) -> u64`,
//!   passing the full 32-byte big-endian `assets: U256` into guest `Heap`.
//!   Because v1 bans `Ref` in external entry signatures and `Int -> Ref` casts,
//!   the entry derives a `RawPointer` to `input_ptr` via
//!   `AddressOf(Place(Const(RawPointer, 0), U8, [Further(input_ptr)]))`.
//! - Emits a 64-byte big-endian `EMIT_LOG` payload (`assets_be32 || shares_be32`,
//!   matching ABI-encoded `(uint256 assets, uint256 shares)`) via `report`.
//! - Writes the 32-byte big-endian `U256` result (`minted_shares` /
//!   `burned_shares` / `total_assets` for warmup) into guest `Heap` at
//!   `input_ptr` and returns the canonical v1 return descriptor
//!   `(input_ptr as u64) | (32u64 << 32)`; the host extracts the 32 bytes
//!   directly via `copy_return_bytes_from_guest(descriptor, &interp.memory)`.
//! - Executes through `vm_interp::Interpreter` + `NearHost` + a deterministic
//!   `NearHostBackend` delegating `mul_div_u256` to
//!   `rattle_morpho_v2::u256::U256::{mul_div_down, mul_div_up}` (and cross-checking
//!   against `rattle_near::near_host::compute_mul_div_u256`) so `SYSCALL 11`
//!   runs through `NearHost::ecall` with full `gas-v1` charging (`5_054` gas).
//! - Verifies exact byte-for-byte post-state and return parity against
//!   `rattle_morpho_v2::erc4626::{deposit, withdraw}` with full-width values
//!   exceeding `u64::MAX` (and shares/supply exceeding `2^192`, producing
//!   `> 2^256` intermediate products that strictly require 512-bit `MULDIV256`).
//! - Measures and pins deterministic cold vs warm VM gas (warmed via read-only
//!   `c_warmup_view` on the same `NearHost`), verifying `warm < cold` and exact
//!   `gas-v1` cold/warm storage delta.
//! - Proves atomic rollback of both VM storage and `MemoryAssetPort` (balances
//!   and finite allowances) on full-width failing paths (insufficient shares,
//!   insufficient vault assets, `MULDIV256` status 1/2, 256-bit add overflow,
//!   `u128` `_totalAssets` cap overflow, OOG, malformed input length, illiquid
//!   vault `MemoryAssetPort::transfer` failure, and `commit_storage_changes`
//!   storage-commit failure).
//!
//! # Lowering notes
//!
//! 1. **Direct `MULDIV256` lowering via `HOST_SYSCALL_ALLOWLIST`:**
//!    `rattle_mir_lower::gate::HOST_SYSCALL_ALLOWLIST` includes all 11
//!    `rattle_*` host-ABI bindings (`IDs 1..=11`, including `rattle_keccak256`
//!    ID 9, `rattle_ecrecover` ID 10, and `rattle_muldiv256` ID 11). Both
//!    `h_muldiv256` and `h_raw_muldiv256` emit `SYSCALL 11` directly through
//!    `rattle_mir_lower::lower` with no placeholder syscall or post-lowering
//!    bytecode patching; `mir_lowerer_directly_lowers_muldiv256_and_precompile_syscalls`
//!    pins this direct lowering and container validation.
//! 2. **External entry `Ref` ban + no `u32 -> RawPointer` cast in `SUBSET_V1`:**
//!    `rattle-mir-lower` (`check.rs:1134`) and `vm-validate` (`lib.rs:176-187`)
//!    forbid `RawPointer` in external entry parameters/returns, while `LOAD`/
//!    `STORE` require `TypeKind::Ref` (`code.rs:118-120`) and `Int <-> Ref`
//!    casts are rejected (`NonIntCast`). Lowered raw entries `(ptr: u32, len: u32)`
//!    must materialize a `RawPointer` from `input_ptr: u32` via
//!    `AddressOf(Place(Const(RawPointer, 0), U8, [Further(input_ptr)]))`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition, UnaryOp,
};
use rattle_mir_lower::{lower, LowerError, RejectionReason};
use rattle_morpho_v2::erc4626::{self, DepositRequestV1, VaultContextV1, WithdrawRequestV1};
use rattle_morpho_v2::fees;
use rattle_morpho_v2::gates::AllowAllPredicate;
use rattle_morpho_v2::mock_adapter::{MockAdapterPort, MockAdapterRegistry};
use rattle_morpho_v2::ports::{AssetPort, MemoryAssetPort};
use rattle_morpho_v2::share_token;
use rattle_morpho_v2::storage_codec::{map_key, scalar_key, MemoryStorage, VaultStorage};
use rattle_morpho_v2::types::{Address, VaultError};
use rattle_morpho_v2::u256::U256;
use rattle_near::abi_wire::{
    canonical_bytecode_hash, copy_return_bytes_from_guest, resolve_export_selector, ReturnCopyError,
};
use rattle_near::near_host::{compute_mul_div_u256, encode_log_frame, NearHost, NearHostBackend};
use rattle_near::policy::ProgramStakeRecordV1;
use rattle_near::storage_keys::guest_storage_key;
use vm_exec_core::ExitReason;
use vm_gas::{words32, GasSchedule};
use vm_interp::abi::HostCode;
use vm_interp::{Interpreter, RunError, DEFAULT_MEMORY_SIZE_BYTES_V1};
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_VIEW_V1};
use vm_spec::limits::{ResourceLimits, MAX_CALL_ARGS_BYTES_V1, MAX_RETURN_BYTES_V1};
use vm_spec::opcodes::Opcode;
use vm_spec::syscalls::v1;
use vm_spec::ErrorCode;
use vm_types::{AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_VERSION_V1};

const ASSET_ADDR: Address = [0xAA; 20];
const VAULT_ADDR: Address = [0x10; 20];
const ALICE_ADDR: Address = [0x01; 20];
const BOB_ADDR: Address = [0x02; 20];

const ASSET_DECIMALS: u8 = 6; // virtual_shares = 10^(18 - 6) = 1_000_000_000_000 (1e12)
const INITIAL_NOW: u64 = 1_700_000_000;

const VM_GAS_BUDGET: Gas = 4_000_000;

// Exact deterministic `.rvm` size and `gas-v1` measurements for this lowered
// full-width U256 Morpho slice (10 functions; `h_muldiv256` emits `SYSCALL 11`
// directly via `rattle_muldiv256`).
// Breakdown:
// - `EXPECTED_MULDIV256_SYSCALL_GAS` = 30 (dispatch_base) + 5_000 (base) + 3 * 8 (96B in) = 5_054.
// - `PINNED_COLD_WARM_DELTA_GAS` = sum over the 4 Morpho storage keys (lens [29, 36, 58, 34],
//   words32 [1, 2, 2, 2]) of `storage_read(cold) - storage_read(warm)` with `out_words = 1025`
//   (32B header + 32 KiB max storage value buffer) = 96_812.
// - `PINNED_WITHDRAW_*_GAS` exceeds `PINNED_DEPOSIT_*_GAS` by 855 gas due to the three extra
//   full-width `h_u256_lt` solvency guards and three 4-limb borrow-propagating subtractions.
const PINNED_RVM_BYTES: usize = 11_104;
const PINNED_CODE_BYTES: usize = 6_292;
const EXPECTED_MULDIV256_SYSCALL_GAS: Gas = 30 + 5_000 + 3 * 8; // 5_054
const PINNED_WARMUP_VIEW_GAS: Gas = 176_498;
const PINNED_DEPOSIT_COLD_GAS: Gas = 344_584;
const PINNED_DEPOSIT_WARM_GAS: Gas = 247_772;
const PINNED_WITHDRAW_COLD_GAS: Gas = 345_439;
const PINNED_WITHDRAW_WARM_GAS: Gas = 248_627;
const PINNED_COLD_WARM_DELTA_GAS: Gas = 96_812;

const FN_DEPOSIT_IDX: u32 = 0;
const FN_WITHDRAW_IDX: u32 = 1;
const FN_WARMUP_VIEW_IDX: u32 = 2;

const SEL_DEPOSIT: u32 = 0x2001;
const SEL_WITHDRAW: u32 = 0x2002;
const SEL_WARMUP_VIEW: u32 = 0x2003;

const ID_FN_DEPOSIT: u64 = 1;
const ID_FN_WITHDRAW: u64 = 2;
const ID_FN_WARMUP_VIEW: u64 = 3;
const ID_FN_MULDIV256: u64 = 10;
const ID_FN_RAW_MULDIV256: u64 = 11;
const ID_FN_READ_U256: u64 = 12;
const ID_FN_SWAP_U256: u64 = 13;
const ID_FN_U256_ADD_CHECKED: u64 = 14;
const ID_FN_U256_LT: u64 = 15;
const ID_FN_U256_SUB_CHECKED: u64 = 16;
const ID_FN_WRITE_U256: u64 = 17;

const ID_TYPE_U256_SLOT: u64 = 100;
const ID_TYPE_MULDIV_INPUT: u64 = 101;
const ID_TYPE_EVENT_PAIR_U256: u64 = 102;
const ID_TYPE_VAULT_WORKSPACE: u64 = 103;
const ID_TYPE_KEY_ASSETS: u64 = 110;
const ID_TYPE_KEY_SUPPLY: u64 = 111;
const ID_TYPE_KEY_USER: u64 = 112;
const ID_TYPE_KEY_VSHARES: u64 = 113;

const ID_STATIC_KEY_ASSETS: u64 = 210;
const ID_STATIC_KEY_SUPPLY: u64 = 211;
const ID_STATIC_KEY_USER: u64 = 212;
const ID_STATIC_KEY_VSHARES: u64 = 213;

// Workspace U256Slot field indices inside `VaultWorkspace` (12 x 32B = 384B).
const WS_ASSETS: u32 = 0;
const WS_TOTAL_ASSETS: u32 = 1;
const WS_TOTAL_SUPPLY: u32 = 2;
const WS_USER_SHARES: u32 = 3;
const WS_VIRTUAL_SHARES: u32 = 4;
const WS_ONE: u32 = 5;
const WS_TOTAL_SHARES: u32 = 6;
const WS_DENOM: u32 = 7;
const WS_SHARES_DELTA: u32 = 8;
const WS_NEW_TOTAL_ASSETS: u32 = 9;
const WS_NEW_TOTAL_SUPPLY: u32 = 10;
const WS_NEW_USER_SHARES: u32 = 11;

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

// Full-width U256 test vectors exceeding u64::MAX (and > 2^192 for shares/supply).
// - `INITIAL_TOTAL_ASSETS` > 2^64, near limb3 wrap so adding `DEPOSIT_ASSETS` carries limb3 -> limb2.
// - `DEPOSIT_ASSETS` > 2^64.
// - `WITHDRAW_ASSETS` > 2^64, causing cross-limb borrow limb2 -> limb3 on subtraction.
// - `INITIAL_ALICE_SHARES` and `INITIAL_BOB_SHARES` have all 4 64-bit limbs non-zero (> 2^192),
//   so `assets * (total_supply + virtual_shares)` exceeds 2^256 (requiring 512-bit MULDIV256).
const INITIAL_TOTAL_ASSETS: U256 = u256_from_be_limbs([0, 0, 5, 0xFFFF_FFFF_FFFF_0000]);
const DEPOSIT_ASSETS: U256 = u256_from_be_limbs([0, 0, 2, 0x0000_0000_0003_4567]);
const WITHDRAW_ASSETS: U256 = u256_from_be_limbs([0, 0, 1, 0x0000_0000_0005_0000]);

const INITIAL_ALICE_SHARES: U256 = u256_from_be_limbs([
    0x0000_0000_0000_0003,
    0xFFFF_FFFF_FFFF_FFFF,
    0x1234_5678_9ABC_DEF0,
    0xFFFF_FFFF_FFFF_F000,
]);
const INITIAL_BOB_SHARES: U256 = u256_from_be_limbs([
    0x0000_0000_0000_0005,
    0x0000_0000_0000_0002,
    0xFEDC_BA98_7654_3210,
    0x0000_0000_0000_2345,
]);
const INITIAL_ALICE_ASSETS: U256 = u256_from_be_limbs([0, 0, 10, 0x0000_0000_0000_0000]);
const INITIAL_ALICE_ALLOWANCE: U256 = u256_from_be_limbs([0, 0, 6, 0x0000_0000_0000_0000]);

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
            predecessor_account_id: AccountIdV1::from_bytes(b"alice.near").expect("alice"),
            signer_account_id: AccountIdV1::from_bytes(b"alice.near").expect("signer"),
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
        // Cross-check parity with `rattle_near`'s built-in software precompile.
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

/// Build a `TypeDefinition` + read-only `Static` holding an exact byte slice
/// (1-byte aligned record of `u8` fields) for guest `STATICS`.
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

/// Helper: `fn h_swap_u256(src_ptr: RawPointer, dst_ptr: RawPointer) -> ()`
/// Converts 4 x `u64` words between 32-byte big-endian and native 4-limb
/// `[limb0(MSW), limb1, limb2, limb3(LSW)]`. Aliasing-safe (`src == dst` ok).
fn build_swap_u256_helper() -> Function {
    let body = vec![
        Statement::Assign(2, Rvalue::Load(place_field(0, 0, 0))),
        Statement::Assign(3, Rvalue::Load(place_field(0, 0, 1))),
        Statement::Assign(4, Rvalue::Load(place_field(0, 0, 2))),
        Statement::Assign(5, Rvalue::Load(place_field(0, 0, 3))),
        Statement::Assign(
            6,
            Rvalue::Unary(UnaryOp::SwapBytes, Ty::Int(IntTy::U64), Operand::Copy(2)),
        ),
        Statement::Assign(
            7,
            Rvalue::Unary(UnaryOp::SwapBytes, Ty::Int(IntTy::U64), Operand::Copy(3)),
        ),
        Statement::Assign(
            8,
            Rvalue::Unary(UnaryOp::SwapBytes, Ty::Int(IntTy::U64), Operand::Copy(4)),
        ),
        Statement::Assign(
            9,
            Rvalue::Unary(UnaryOp::SwapBytes, Ty::Int(IntTy::U64), Operand::Copy(5)),
        ),
        Statement::Store(place_field(1, 0, 0), Operand::Copy(6)),
        Statement::Store(place_field(1, 0, 1), Operand::Copy(7)),
        Statement::Store(place_field(1, 0, 2), Operand::Copy(8)),
        Statement::Store(place_field(1, 0, 3), Operand::Copy(9)),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

    Function {
        id: ID_FN_SWAP_U256,
        name: "h_swap_u256".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::RawPointer],
        result: Ty::Unit,
        variables: vec![Ty::Int(IntTy::U64); 8], // locals 2..=9
        entry: Entry::Start,
        body,
    }
}

/// Helper: `fn h_read_u256(key_ptr: RawPointer, key_len: u32, out_ptr: RawPointer) -> ()`
/// Reads all 32 big-endian bytes of a Morpho `U256` storage slot into `out_ptr`
/// as native 4-limb `[limb0, limb1, limb2, limb3]`. Absent keys yield zero;
/// present keys with length != 32 abort with `UserAbort`.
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
        // Absent key -> zero all 4 limbs (matches storage_codec::get_bytes32).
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
        // Present key must have exact 32-byte length.
        Statement::Assign(
            5,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U64), (1u64 << 63) | 32),
            ),
        ),
        Statement::Cond(
            Operand::Copy(5),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        // Decode 32 big-endian bytes in-place to 4 native u64 limbs.
        Statement::Call(
            6,
            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
            vec![Operand::Copy(2), Operand::Copy(2)],
        ),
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
        variables: vec![
            Ty::Int(IntTy::U64), // 3: read descriptor
            Ty::Bool,            // 4: is_absent
            Ty::Bool,            // 5: len_mismatch
            Ty::Unit,            // 6: swap call result
        ],
        entry: Entry::Start,
        body,
    }
}

/// Helper: `fn h_write_u256(key_ptr: RawPointer, key_len: u32, val_ptr: RawPointer) -> ()`
/// Encodes all 4 native limbs at `val_ptr` to 32 big-endian bytes and persists
/// via `STORAGE_WRITE`.
fn build_write_u256_helper() -> Function {
    let body = vec![
        Statement::WithStorage(
            3,
            Ty::Term(0),
            vec![
                Statement::Call(
                    4,
                    FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                    vec![Operand::Copy(2), Operand::Copy(3)],
                ),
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
        variables: vec![
            Ty::RawPointer,      // 3: be_buf
            Ty::Unit,            // 4: swap result
            Ty::Int(IntTy::U64), // 5: storage_write status
        ],
        entry: Entry::Start,
        body,
    }
}

/// Helper: `fn h_u256_add_checked(a_ptr: RawPointer, b_ptr: RawPointer, out_ptr: RawPointer) -> ()`
/// Full 4-limb unsigned 256-bit checked addition (`out = a + b`).
/// Traps with `ErrorCode::Overflow` (207) on 256-bit carry-out.
fn build_u256_add_checked_helper() -> Function {
    // Params: 0 = a_ptr, 1 = b_ptr, 2 = out_ptr
    // Locals:
    //  3..=6  : a0..a3 (u64)
    //  7..=10 : b0..b3 (u64)
    // 11      : s3 (u64)
    // 12      : c3_b (bool)
    // 13      : c3 (u64)
    // 14      : t2 (u64)
    // 15      : c2a_b (bool)
    // 16      : c2a (u64)
    // 17      : s2 (u64)
    // 18      : c2b_b (bool)
    // 19      : c2b (u64)
    // 20      : c2 (u64)
    // 21      : t1 (u64)
    // 22      : c1a_b (bool)
    // 23      : c1a (u64)
    // 24      : s1 (u64)
    // 25      : c1b_b (bool)
    // 26      : c1b (u64)
    // 27      : c1 (u64)
    // 28      : t0 (u64)
    // 29      : c0a_b (bool)
    // 30      : s0 (u64)
    // 31      : c0b_b (bool)
    // 32      : ovf (bool)
    // 33      : trap_tmp (u64)
    let body = vec![
        // Load all 8 limbs first (aliasing-safe).
        Statement::Assign(3, Rvalue::Load(place_field(0, 0, 0))),
        Statement::Assign(4, Rvalue::Load(place_field(0, 0, 1))),
        Statement::Assign(5, Rvalue::Load(place_field(0, 0, 2))),
        Statement::Assign(6, Rvalue::Load(place_field(0, 0, 3))),
        Statement::Assign(7, Rvalue::Load(place_field(1, 0, 0))),
        Statement::Assign(8, Rvalue::Load(place_field(1, 0, 1))),
        Statement::Assign(9, Rvalue::Load(place_field(1, 0, 2))),
        Statement::Assign(10, Rvalue::Load(place_field(1, 0, 3))),
        // Limb 3 (LSW): s3 = a3 +% b3; c3 = (s3 < a3) as u64
        Statement::Assign(
            11,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Copy(10),
            ),
        ),
        Statement::Assign(
            12,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(11),
                Operand::Copy(6),
            ),
        ),
        Statement::Assign(
            13,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(12)),
        ),
        // Limb 2: t2 = a2 +% b2; s2 = t2 +% c3; c2 = (t2 < a2) | (s2 < t2)
        Statement::Assign(
            14,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(5),
                Operand::Copy(9),
            ),
        ),
        Statement::Assign(
            15,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(14),
                Operand::Copy(5),
            ),
        ),
        Statement::Assign(
            16,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(15)),
        ),
        Statement::Assign(
            17,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(14),
                Operand::Copy(13),
            ),
        ),
        Statement::Assign(
            18,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(17),
                Operand::Copy(14),
            ),
        ),
        Statement::Assign(
            19,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(18)),
        ),
        Statement::Assign(
            20,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(16),
                Operand::Copy(19),
            ),
        ),
        // Limb 1: t1 = a1 +% b1; s1 = t1 +% c2; c1 = (t1 < a1) | (s1 < t1)
        Statement::Assign(
            21,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(4),
                Operand::Copy(8),
            ),
        ),
        Statement::Assign(
            22,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(21),
                Operand::Copy(4),
            ),
        ),
        Statement::Assign(
            23,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(22)),
        ),
        Statement::Assign(
            24,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(21),
                Operand::Copy(20),
            ),
        ),
        Statement::Assign(
            25,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(24),
                Operand::Copy(21),
            ),
        ),
        Statement::Assign(
            26,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(25)),
        ),
        Statement::Assign(
            27,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(23),
                Operand::Copy(26),
            ),
        ),
        // Limb 0 (MSW): t0 = a0 +% b0; s0 = t0 +% c1; ovf = (t0 < a0) | (s0 < t0)
        Statement::Assign(
            28,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Copy(7),
            ),
        ),
        Statement::Assign(
            29,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(28),
                Operand::Copy(3),
            ),
        ),
        Statement::Assign(
            30,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(28),
                Operand::Copy(27),
            ),
        ),
        Statement::Assign(
            31,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(30),
                Operand::Copy(28),
            ),
        ),
        Statement::Assign(
            32,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Bool,
                Operand::Copy(29),
                Operand::Copy(31),
            ),
        ),
        Statement::Cond(
            Operand::Copy(32),
            vec![Statement::Assign(
                33,
                Rvalue::Binary(
                    BinaryOp::Add(Mode::Strict),
                    Ty::Int(IntTy::U64),
                    Operand::Constant(Ty::Int(IntTy::U64), u64::MAX),
                    Operand::Constant(Ty::Int(IntTy::U64), 1),
                ),
            )],
            Vec::new(),
        ),
        Statement::Store(place_field(2, 0, 0), Operand::Copy(30)),
        Statement::Store(place_field(2, 0, 1), Operand::Copy(24)),
        Statement::Store(place_field(2, 0, 2), Operand::Copy(17)),
        Statement::Store(place_field(2, 0, 3), Operand::Copy(11)),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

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
            Ty::Int(IntTy::U64), // 11: s3
            Ty::Bool,            // 12: c3_b
            Ty::Int(IntTy::U64), // 13: c3
            Ty::Int(IntTy::U64), // 14: t2
            Ty::Bool,            // 15: c2a_b
            Ty::Int(IntTy::U64), // 16: c2a
            Ty::Int(IntTy::U64), // 17: s2
            Ty::Bool,            // 18: c2b_b
            Ty::Int(IntTy::U64), // 19: c2b
            Ty::Int(IntTy::U64), // 20: c2
            Ty::Int(IntTy::U64), // 21: t1
            Ty::Bool,            // 22: c1a_b
            Ty::Int(IntTy::U64), // 23: c1a
            Ty::Int(IntTy::U64), // 24: s1
            Ty::Bool,            // 25: c1b_b
            Ty::Int(IntTy::U64), // 26: c1b
            Ty::Int(IntTy::U64), // 27: c1
            Ty::Int(IntTy::U64), // 28: t0
            Ty::Bool,            // 29: c0a_b
            Ty::Int(IntTy::U64), // 30: s0
            Ty::Bool,            // 31: c0b_b
            Ty::Bool,            // 32: ovf
            Ty::Int(IntTy::U64), // 33: trap_tmp
        ],
        entry: Entry::Start,
        body,
    }
}

/// Helper: `fn h_u256_sub_checked(a_ptr: RawPointer, b_ptr: RawPointer, out_ptr: RawPointer) -> ()`
/// Full 4-limb unsigned 256-bit checked subtraction (`out = a - b`).
/// Aborts (`UserAbort` 204) on underflow.
fn build_u256_sub_checked_helper() -> Function {
    let body = vec![
        Statement::Assign(3, Rvalue::Load(place_field(0, 0, 0))),
        Statement::Assign(4, Rvalue::Load(place_field(0, 0, 1))),
        Statement::Assign(5, Rvalue::Load(place_field(0, 0, 2))),
        Statement::Assign(6, Rvalue::Load(place_field(0, 0, 3))),
        Statement::Assign(7, Rvalue::Load(place_field(1, 0, 0))),
        Statement::Assign(8, Rvalue::Load(place_field(1, 0, 1))),
        Statement::Assign(9, Rvalue::Load(place_field(1, 0, 2))),
        Statement::Assign(10, Rvalue::Load(place_field(1, 0, 3))),
        // Limb 3 (LSW): br3 = (a3 < b3) as u64; d3 = a3 -% b3
        Statement::Assign(
            11,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Copy(10),
            ),
        ),
        Statement::Assign(
            12,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(11)),
        ),
        Statement::Assign(
            13,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Copy(10),
            ),
        ),
        // Limb 2: br2a = (a2 < b2); t2 = a2 -% b2; br2b = (t2 < br3); d2 = t2 -% br3; br2 = br2a | br2b
        Statement::Assign(
            14,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(5),
                Operand::Copy(9),
            ),
        ),
        Statement::Assign(
            15,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(14)),
        ),
        Statement::Assign(
            16,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(5),
                Operand::Copy(9),
            ),
        ),
        Statement::Assign(
            17,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(16),
                Operand::Copy(12),
            ),
        ),
        Statement::Assign(
            18,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(17)),
        ),
        Statement::Assign(
            19,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(16),
                Operand::Copy(12),
            ),
        ),
        Statement::Assign(
            20,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(15),
                Operand::Copy(18),
            ),
        ),
        // Limb 1: br1a = (a1 < b1); t1 = a1 -% b1; br1b = (t1 < br2); d1 = t1 -% br2; br1 = br1a | br1b
        Statement::Assign(
            21,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(4),
                Operand::Copy(8),
            ),
        ),
        Statement::Assign(
            22,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(21)),
        ),
        Statement::Assign(
            23,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(4),
                Operand::Copy(8),
            ),
        ),
        Statement::Assign(
            24,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(23),
                Operand::Copy(20),
            ),
        ),
        Statement::Assign(
            25,
            Rvalue::Cast(Ty::Bool, Ty::Int(IntTy::U64), Operand::Copy(24)),
        ),
        Statement::Assign(
            26,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(23),
                Operand::Copy(20),
            ),
        ),
        Statement::Assign(
            27,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(22),
                Operand::Copy(25),
            ),
        ),
        // Limb 0 (MSW): br0a = (a0 < b0); t0 = a0 -% b0; br0b = (t0 < br1); d0 = t0 -% br1; unf = br0a | br0b
        Statement::Assign(
            28,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Copy(7),
            ),
        ),
        Statement::Assign(
            29,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(3),
                Operand::Copy(7),
            ),
        ),
        Statement::Assign(
            30,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(29),
                Operand::Copy(27),
            ),
        ),
        Statement::Assign(
            31,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Wrapping),
                Ty::Int(IntTy::U64),
                Operand::Copy(29),
                Operand::Copy(27),
            ),
        ),
        Statement::Assign(
            32,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Bool,
                Operand::Copy(28),
                Operand::Copy(30),
            ),
        ),
        Statement::Cond(
            Operand::Copy(32),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        Statement::Store(place_field(2, 0, 0), Operand::Copy(31)),
        Statement::Store(place_field(2, 0, 1), Operand::Copy(26)),
        Statement::Store(place_field(2, 0, 2), Operand::Copy(19)),
        Statement::Store(place_field(2, 0, 3), Operand::Copy(13)),
        Statement::Return(Operand::Constant(Ty::Unit, 0)),
    ];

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
            Ty::Bool,            // 11: br3_b
            Ty::Int(IntTy::U64), // 12: br3
            Ty::Int(IntTy::U64), // 13: d3
            Ty::Bool,            // 14: br2a_b
            Ty::Int(IntTy::U64), // 15: br2a
            Ty::Int(IntTy::U64), // 16: t2
            Ty::Bool,            // 17: br2b_b
            Ty::Int(IntTy::U64), // 18: br2b
            Ty::Int(IntTy::U64), // 19: d2
            Ty::Int(IntTy::U64), // 20: br2
            Ty::Bool,            // 21: br1a_b
            Ty::Int(IntTy::U64), // 22: br1a
            Ty::Int(IntTy::U64), // 23: t1
            Ty::Bool,            // 24: br1b_b
            Ty::Int(IntTy::U64), // 25: br1b
            Ty::Int(IntTy::U64), // 26: d1
            Ty::Int(IntTy::U64), // 27: br1
            Ty::Bool,            // 28: br0a_b
            Ty::Int(IntTy::U64), // 29: t0
            Ty::Bool,            // 30: br0b_b
            Ty::Int(IntTy::U64), // 31: d0
            Ty::Bool,            // 32: unf
        ],
        entry: Entry::Start,
        body,
    }
}

/// Helper: `fn h_u256_lt(a_ptr: RawPointer, b_ptr: RawPointer) -> bool`
/// Full 4-limb unsigned 256-bit strict comparison (`a < b`).
fn build_u256_lt_helper() -> Function {
    let body = vec![
        // Limb 0 (MSW)
        Statement::Assign(2, Rvalue::Load(place_field(0, 0, 0))),
        Statement::Assign(3, Rvalue::Load(place_field(1, 0, 0))),
        Statement::Assign(
            4,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(2),
                Operand::Copy(3),
            ),
        ),
        Statement::Cond(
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
        ),
        // Limb 1
        Statement::Assign(2, Rvalue::Load(place_field(0, 0, 1))),
        Statement::Assign(3, Rvalue::Load(place_field(1, 0, 1))),
        Statement::Assign(
            4,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(2),
                Operand::Copy(3),
            ),
        ),
        Statement::Cond(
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
        ),
        // Limb 2
        Statement::Assign(2, Rvalue::Load(place_field(0, 0, 2))),
        Statement::Assign(3, Rvalue::Load(place_field(1, 0, 2))),
        Statement::Assign(
            4,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(2),
                Operand::Copy(3),
            ),
        ),
        Statement::Cond(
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
        ),
        // Limb 3 (LSW)
        Statement::Assign(2, Rvalue::Load(place_field(0, 0, 3))),
        Statement::Assign(3, Rvalue::Load(place_field(1, 0, 3))),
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
    ];

    Function {
        id: ID_FN_U256_LT,
        name: "h_u256_lt".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::RawPointer],
        result: Ty::Bool,
        variables: vec![
            Ty::Int(IntTy::U64), // 2: ai
            Ty::Int(IntTy::U64), // 3: bi
            Ty::Bool,            // 4: ne
            Ty::Bool,            // 5: lt
        ],
        entry: Entry::Start,
        body,
    }
}

/// Isolated 1-syscall trampoline for `MULDIV256` (ID 11, arity 4).
///
/// Lowers directly via `rattle_mir_lower::lower` using
/// `Intrinsic::SystemCall(b"rattle_muldiv256")`, emitting `SYSCALL 11`
/// (`v1::MULDIV256`) at offset 24 of the 42-byte function slice.
fn build_raw_muldiv256_trampoline() -> Function {
    Function {
        id: ID_FN_RAW_MULDIV256,
        name: "h_raw_muldiv256".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![
            Ty::RawPointer,      // 0: in_ptr (96B BE a||y||d)
            Ty::Int(IntTy::U32), // 1: in_len (96)
            Ty::RawPointer,      // 2: out_ptr (32B BE quotient)
            Ty::Int(IntTy::U32), // 3: round_up (0 = floor, 1 = ceil)
        ],
        result: Ty::Int(IntTy::U64),
        variables: vec![Ty::Int(IntTy::U64)], // 4: status (0 ok, 1 div0, 2 overflow)
        entry: Entry::Start,
        body: vec![
            Statement::Assign(
                4,
                Rvalue::Intrinsic(
                    Intrinsic::SystemCall(b"rattle_muldiv256".to_vec()),
                    vec![
                        Operand::Copy(0),
                        Operand::Copy(1),
                        Operand::Copy(2),
                        Operand::Copy(3),
                    ],
                ),
            ),
            Statement::Return(Operand::Copy(4)),
        ],
    }
}

/// Helper: `fn h_muldiv256(a_ptr, y_ptr, d_ptr, out_ptr, round_up: u32) -> ()`
/// Packs native 4-limb `(a, y, d)` into 96 big-endian bytes, invokes
/// `Intrinsic::SystemCall(b"rattle_muldiv256")` (`SYSCALL 11`, `MULDIV256`)
/// directly, aborts (`UserAbort`) on status 1 (div-by-zero), status 2
/// (overflow), or any non-zero status, and decodes the 32-byte BE quotient
/// into native 4-limb `out_ptr`.
fn build_muldiv256_helper() -> Function {
    // Generics terms:
    //  0 -> MulDivInput (Record [U256Slot, U256Slot, U256Slot], 96B)
    //  1 -> U256Slot (32B)
    // Params: 0 = a_ptr, 1 = y_ptr, 2 = d_ptr, 3 = out_ptr, 4 = round_up (u32)
    // Locals:
    //  5: in_buf (RawPointer)
    //  6: be_out (RawPointer)
    //  7: in_a (RawPointer)
    //  8: in_y (RawPointer)
    //  9: in_d (RawPointer)
    // 10: unit_tmp (Unit)
    // 11: status (u64)
    // 12: status_nonzero (bool)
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
                    Statement::Call(
                        10,
                        FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                        vec![Operand::Copy(0), Operand::Copy(7)],
                    ),
                    Statement::Call(
                        10,
                        FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                        vec![Operand::Copy(1), Operand::Copy(8)],
                    ),
                    Statement::Call(
                        10,
                        FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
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
                    // Handle status 1 (div-by-zero) / status 2 (overflow) by aborting.
                    Statement::Assign(
                        12,
                        Rvalue::Binary(
                            BinaryOp::Ne,
                            Ty::Int(IntTy::U64),
                            Operand::Copy(11),
                            Operand::Constant(Ty::Int(IntTy::U64), 0),
                        ),
                    ),
                    Statement::Cond(
                        Operand::Copy(12),
                        vec![Statement::Abort(AbortKind::UserAbort)],
                        Vec::new(),
                    ),
                    // Decode 32-byte BE quotient into native 4-limb out_ptr.
                    Statement::Call(
                        10,
                        FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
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

/// Pack `(ptr: u32 in ptr_local, const_len: u64)` into `(ptr as u64) | (const_len << 32)`.
fn pack_fixed_descriptor_stmts(
    ptr_local: u32,
    const_len: u64,
    tmp_ptr64: u32,
    tmp_desc: u32,
) -> Vec<Statement> {
    vec![
        Statement::Assign(
            tmp_ptr64,
            Rvalue::Cast(
                Ty::Int(IntTy::U32),
                Ty::Int(IntTy::U64),
                Operand::Copy(ptr_local),
            ),
        ),
        Statement::Assign(
            tmp_desc,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(tmp_ptr64),
                Operand::Constant(Ty::Int(IntTy::U64), const_len << 32),
            ),
        ),
        Statement::Return(Operand::Copy(tmp_desc)),
    ]
}

/// Shared setup statements inside `VaultWorkspace` (term 0) for deposit/withdraw:
/// resolves all 4 static keys and all 12 workspace slot pointers, decodes the
/// 32-byte BE `assets` input from `input_ref` (local 3), reads all 4 Morpho
/// storage slots, and initializes `one = U256::ONE`.
fn workspace_init_and_read_stmts(
    assets_key_len: u64,
    supply_key_len: u64,
    user_key_len: u64,
    vshares_key_len: u64,
) -> Vec<Statement> {
    // Locals layout shared by `a_deposit` and `b_withdraw`:
    //  0: input_ptr (u32)
    //  1: input_len (u32)
    //  2: bad_len (bool)
    //  3: input_ref (RawPointer derived from input_ptr)
    //  4: ws_ptr (RawPointer to VaultWorkspace, term 0)
    //  5: k_assets (RawPointer)
    //  6: k_supply (RawPointer)
    //  7: k_user (RawPointer)
    //  8: k_vshares (RawPointer)
    //  9..=20: p_assets..p_new_user_shares (12 RawPointers to U256Slot)
    // 21: unit_tmp (Unit)
    vec![
        Statement::Assign(5, Rvalue::StaticPointer(ID_STATIC_KEY_ASSETS)),
        Statement::Assign(6, Rvalue::StaticPointer(ID_STATIC_KEY_SUPPLY)),
        Statement::Assign(7, Rvalue::StaticPointer(ID_STATIC_KEY_USER)),
        Statement::Assign(8, Rvalue::StaticPointer(ID_STATIC_KEY_VSHARES)),
        Statement::Assign(9, Rvalue::AddressOf(place_field(4, 0, WS_ASSETS))),
        Statement::Assign(10, Rvalue::AddressOf(place_field(4, 0, WS_TOTAL_ASSETS))),
        Statement::Assign(11, Rvalue::AddressOf(place_field(4, 0, WS_TOTAL_SUPPLY))),
        Statement::Assign(12, Rvalue::AddressOf(place_field(4, 0, WS_USER_SHARES))),
        Statement::Assign(13, Rvalue::AddressOf(place_field(4, 0, WS_VIRTUAL_SHARES))),
        Statement::Assign(14, Rvalue::AddressOf(place_field(4, 0, WS_ONE))),
        Statement::Assign(15, Rvalue::AddressOf(place_field(4, 0, WS_TOTAL_SHARES))),
        Statement::Assign(16, Rvalue::AddressOf(place_field(4, 0, WS_DENOM))),
        Statement::Assign(17, Rvalue::AddressOf(place_field(4, 0, WS_SHARES_DELTA))),
        Statement::Assign(
            18,
            Rvalue::AddressOf(place_field(4, 0, WS_NEW_TOTAL_ASSETS)),
        ),
        Statement::Assign(
            19,
            Rvalue::AddressOf(place_field(4, 0, WS_NEW_TOTAL_SUPPLY)),
        ),
        Statement::Assign(20, Rvalue::AddressOf(place_field(4, 0, WS_NEW_USER_SHARES))),
        // Decode 32-byte BE assets from raw entry Heap buffer into native limbs.
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
            vec![Operand::Copy(3), Operand::Copy(9)],
        ),
        // Read all 4 Morpho storage keys (32-byte BE -> native 4 limbs).
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
            vec![
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), assets_key_len),
                Operand::Copy(10),
            ],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
            vec![
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U32), supply_key_len),
                Operand::Copy(11),
            ],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
            vec![
                Operand::Copy(7),
                Operand::Constant(Ty::Int(IntTy::U32), user_key_len),
                Operand::Copy(12),
            ],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
            vec![
                Operand::Copy(8),
                Operand::Constant(Ty::Int(IntTy::U32), vshares_key_len),
                Operand::Copy(13),
            ],
        ),
        // Initialize one = [0, 0, 0, 1] (term 1 = U256Slot).
        Statement::Store(
            place_field(14, 1, 0),
            Operand::Constant(Ty::Int(IntTy::U64), 0),
        ),
        Statement::Store(
            place_field(14, 1, 1),
            Operand::Constant(Ty::Int(IntTy::U64), 0),
        ),
        Statement::Store(
            place_field(14, 1, 2),
            Operand::Constant(Ty::Int(IntTy::U64), 0),
        ),
        Statement::Store(
            place_field(14, 1, 3),
            Operand::Constant(Ty::Int(IntTy::U64), 1),
        ),
    ]
}

fn emit_event_and_write_return_stmts(
    ev_ptr_local: u32,
    ev_assets_local: u32,
    ev_shares_local: u32,
    report_res_local: u32,
) -> Vec<Statement> {
    // Generics term 2 = EventPairU256 (Record [U256Slot, U256Slot], 64B).
    vec![
        Statement::WithStorage(
            ev_ptr_local,
            Ty::Term(2),
            vec![
                Statement::Assign(
                    ev_assets_local,
                    Rvalue::AddressOf(place_field(ev_ptr_local, 2, 0)),
                ),
                Statement::Assign(
                    ev_shares_local,
                    Rvalue::AddressOf(place_field(ev_ptr_local, 2, 1)),
                ),
                Statement::Call(
                    21,
                    FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                    vec![Operand::Copy(9), Operand::Copy(ev_assets_local)],
                ),
                Statement::Call(
                    21,
                    FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                    vec![Operand::Copy(17), Operand::Copy(ev_shares_local)],
                ),
                Statement::Assign(
                    report_res_local,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"report".to_vec()),
                        vec![
                            Operand::Copy(ev_ptr_local),
                            Operand::Constant(Ty::Int(IntTy::U32), 64),
                        ],
                    ),
                ),
            ],
        ),
        // Write 32-byte BE result (`minted_shares` or `burned_shares`) in-place
        // to the entry Heap buffer at `input_ref` (local 3).
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
            vec![Operand::Copy(17), Operand::Copy(3)],
        ),
    ]
}

fn build_deposit_fn(
    assets_key_len: u64,
    supply_key_len: u64,
    user_key_len: u64,
    vshares_key_len: u64,
) -> Function {
    // fn a_deposit(input_ptr: u32, input_len: u32) -> u64 (return descriptor: ptr | (32 << 32))
    //   minted_shares = floor(assets * (total_supply + virtual_shares) / (total_assets + 1))
    let mut inner = workspace_init_and_read_stmts(
        assets_key_len,
        supply_key_len,
        user_key_len,
        vshares_key_len,
    );
    inner.extend(vec![
        // total_shares = total_supply + virtual_shares (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(11), Operand::Copy(13), Operand::Copy(15)],
        ),
        // denom = total_assets + 1 (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(10), Operand::Copy(14), Operand::Copy(16)],
        ),
        // minted_shares = mul_div_down(assets, total_shares, denom) via MULDIV256 (ID 11)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_MULDIV256, Vec::new()),
            vec![
                Operand::Copy(9),
                Operand::Copy(15),
                Operand::Copy(16),
                Operand::Copy(17),
                Operand::Constant(Ty::Int(IntTy::U32), 0), // round_up = 0 (floor)
            ],
        ),
        // new_total_assets = total_assets + assets (checked 256-bit + uint128 Morpho bound)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(10), Operand::Copy(9), Operand::Copy(18)],
        ),
        Statement::Assign(22, Rvalue::Load(place_field(18, 1, 0))),
        Statement::Assign(23, Rvalue::Load(place_field(18, 1, 1))),
        Statement::Assign(
            24,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(22),
                Operand::Copy(23),
            ),
        ),
        Statement::Assign(
            25,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(24),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(25),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        // new_total_supply = total_supply + minted_shares (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(11), Operand::Copy(17), Operand::Copy(19)],
        ),
        // new_user_shares = user_shares + minted_shares (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(12), Operand::Copy(17), Operand::Copy(20)],
        ),
        // Persist all 3 full-width 32-byte big-endian slots.
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), assets_key_len),
                Operand::Copy(18),
            ],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U32), supply_key_len),
                Operand::Copy(19),
            ],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(7),
                Operand::Constant(Ty::Int(IntTy::U32), user_key_len),
                Operand::Copy(20),
            ],
        ),
    ]);
    inner.extend(emit_event_and_write_return_stmts(26, 27, 28, 29));

    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        Statement::Cond(
            Operand::Copy(2),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(4, Ty::Term(0), inner),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 32, 30, 31));

    Function {
        id: ID_FN_DEPOSIT,
        name: "a_deposit".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_VAULT_WORKSPACE, Vec::new()),
                Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
                Term::Named(ID_TYPE_EVENT_PAIR_U256, Vec::new()),
            ],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 2: bad_len
            Ty::RawPointer,      // 3: input_ref
            Ty::RawPointer,      // 4: ws_ptr
            Ty::RawPointer,      // 5: k_assets
            Ty::RawPointer,      // 6: k_supply
            Ty::RawPointer,      // 7: k_user
            Ty::RawPointer,      // 8: k_vshares
            Ty::RawPointer,      // 9: p_assets
            Ty::RawPointer,      // 10: p_total_assets
            Ty::RawPointer,      // 11: p_total_supply
            Ty::RawPointer,      // 12: p_user_shares
            Ty::RawPointer,      // 13: p_virtual_shares
            Ty::RawPointer,      // 14: p_one
            Ty::RawPointer,      // 15: p_total_shares
            Ty::RawPointer,      // 16: p_denom
            Ty::RawPointer,      // 17: p_minted_shares
            Ty::RawPointer,      // 18: p_new_total_assets
            Ty::RawPointer,      // 19: p_new_total_supply
            Ty::RawPointer,      // 20: p_new_user_shares
            Ty::Unit,            // 21: unit_tmp
            Ty::Int(IntTy::U64), // 22: new_ta.limb0
            Ty::Int(IntTy::U64), // 23: new_ta.limb1
            Ty::Int(IntTy::U64), // 24: limb0 | limb1
            Ty::Bool,            // 25: exceeds_u128
            Ty::RawPointer,      // 26: ev_ptr
            Ty::RawPointer,      // 27: ev_assets
            Ty::RawPointer,      // 28: ev_shares
            Ty::Int(IntTy::U64), // 29: report_res
            Ty::Int(IntTy::U64), // 30: ptr64
            Ty::Int(IntTy::U64), // 31: return descriptor
        ],
        entry: Entry::Start,
        body,
    }
}

fn build_withdraw_fn(
    assets_key_len: u64,
    supply_key_len: u64,
    user_key_len: u64,
    vshares_key_len: u64,
) -> Function {
    // fn b_withdraw(input_ptr: u32, input_len: u32) -> u64 (return descriptor: ptr | (32 << 32))
    //   burned_shares = ceil(assets * (total_supply + virtual_shares) / (total_assets + 1))
    let mut inner = workspace_init_and_read_stmts(
        assets_key_len,
        supply_key_len,
        user_key_len,
        vshares_key_len,
    );
    inner.extend(vec![
        // total_shares = total_supply + virtual_shares (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(11), Operand::Copy(13), Operand::Copy(15)],
        ),
        // denom = total_assets + 1 (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(10), Operand::Copy(14), Operand::Copy(16)],
        ),
        // burned_shares = mul_div_up(assets, total_shares, denom) via MULDIV256 (ID 11)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_MULDIV256, Vec::new()),
            vec![
                Operand::Copy(9),
                Operand::Copy(15),
                Operand::Copy(16),
                Operand::Copy(17),
                Operand::Constant(Ty::Int(IntTy::U32), 1), // round_up = 1 (ceil)
            ],
        ),
        // Enforce Morpho uint128 assets bound (`assets.toUint128()`).
        Statement::Assign(22, Rvalue::Load(place_field(9, 1, 0))),
        Statement::Assign(23, Rvalue::Load(place_field(9, 1, 1))),
        Statement::Assign(
            24,
            Rvalue::Binary(
                BinaryOp::BitOr,
                Ty::Int(IntTy::U64),
                Operand::Copy(22),
                Operand::Copy(23),
            ),
        ),
        Statement::Assign(
            25,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U64),
                Operand::Copy(24),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(25),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        // Full-width 256-bit solvency and user share balance guards before any state write:
        //   user_shares >= burned_shares, total_supply >= burned_shares, total_assets >= assets.
        Statement::Call(
            26,
            FunctionRef::Function(ID_FN_U256_LT, Vec::new()),
            vec![Operand::Copy(12), Operand::Copy(17)],
        ),
        Statement::Cond(
            Operand::Copy(26),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        Statement::Call(
            26,
            FunctionRef::Function(ID_FN_U256_LT, Vec::new()),
            vec![Operand::Copy(11), Operand::Copy(17)],
        ),
        Statement::Cond(
            Operand::Copy(26),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        Statement::Call(
            26,
            FunctionRef::Function(ID_FN_U256_LT, Vec::new()),
            vec![Operand::Copy(10), Operand::Copy(9)],
        ),
        Statement::Cond(
            Operand::Copy(26),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        // Checked 256-bit subtractions.
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_SUB_CHECKED, Vec::new()),
            vec![Operand::Copy(10), Operand::Copy(9), Operand::Copy(18)],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_SUB_CHECKED, Vec::new()),
            vec![Operand::Copy(11), Operand::Copy(17), Operand::Copy(19)],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_SUB_CHECKED, Vec::new()),
            vec![Operand::Copy(12), Operand::Copy(17), Operand::Copy(20)],
        ),
        // Persist all 3 full-width 32-byte big-endian slots.
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), assets_key_len),
                Operand::Copy(18),
            ],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U32), supply_key_len),
                Operand::Copy(19),
            ],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(7),
                Operand::Constant(Ty::Int(IntTy::U32), user_key_len),
                Operand::Copy(20),
            ],
        ),
    ]);
    inner.extend(emit_event_and_write_return_stmts(27, 28, 29, 30));

    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        Statement::Cond(
            Operand::Copy(2),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(4, Ty::Term(0), inner),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 32, 31, 32));

    Function {
        id: ID_FN_WITHDRAW,
        name: "b_withdraw".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_VAULT_WORKSPACE, Vec::new()),
                Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
                Term::Named(ID_TYPE_EVENT_PAIR_U256, Vec::new()),
            ],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 2: bad_len
            Ty::RawPointer,      // 3: input_ref
            Ty::RawPointer,      // 4: ws_ptr
            Ty::RawPointer,      // 5: k_assets
            Ty::RawPointer,      // 6: k_supply
            Ty::RawPointer,      // 7: k_user
            Ty::RawPointer,      // 8: k_vshares
            Ty::RawPointer,      // 9: p_assets
            Ty::RawPointer,      // 10: p_total_assets
            Ty::RawPointer,      // 11: p_total_supply
            Ty::RawPointer,      // 12: p_user_shares
            Ty::RawPointer,      // 13: p_virtual_shares
            Ty::RawPointer,      // 14: p_one
            Ty::RawPointer,      // 15: p_total_shares
            Ty::RawPointer,      // 16: p_denom
            Ty::RawPointer,      // 17: p_burned_shares
            Ty::RawPointer,      // 18: p_new_total_assets
            Ty::RawPointer,      // 19: p_new_total_supply
            Ty::RawPointer,      // 20: p_new_user_shares
            Ty::Unit,            // 21: unit_tmp
            Ty::Int(IntTy::U64), // 22: assets.limb0
            Ty::Int(IntTy::U64), // 23: assets.limb1
            Ty::Int(IntTy::U64), // 24: limb0 | limb1
            Ty::Bool,            // 25: exceeds_u128
            Ty::Bool,            // 26: lt_guard
            Ty::RawPointer,      // 27: ev_ptr
            Ty::RawPointer,      // 28: ev_assets
            Ty::RawPointer,      // 29: ev_shares
            Ty::Int(IntTy::U64), // 30: report_res
            Ty::Int(IntTy::U64), // 31: ptr64
            Ty::Int(IntTy::U64), // 32: return descriptor
        ],
        entry: Entry::Start,
        body,
    }
}

fn build_warmup_view_fn(
    assets_key_len: u64,
    supply_key_len: u64,
    user_key_len: u64,
    vshares_key_len: u64,
) -> Function {
    // fn c_warmup_view(input_ptr: u32, input_len: u32) -> u64 (return descriptor: ptr | (32 << 32))
    // Reads all 4 Morpho storage keys without mutating, writes 32-byte BE
    // `total_assets` into `input_ptr`, and returns the canonical return descriptor.
    let mut body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 32),
            ),
        ),
        Statement::Cond(
            Operand::Copy(2),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(
            4,
            Ty::Term(0),
            vec![
                Statement::Assign(5, Rvalue::StaticPointer(ID_STATIC_KEY_ASSETS)),
                Statement::Assign(6, Rvalue::StaticPointer(ID_STATIC_KEY_SUPPLY)),
                Statement::Assign(7, Rvalue::StaticPointer(ID_STATIC_KEY_USER)),
                Statement::Assign(8, Rvalue::StaticPointer(ID_STATIC_KEY_VSHARES)),
                Statement::Assign(9, Rvalue::AddressOf(place_field(4, 0, WS_TOTAL_ASSETS))),
                Statement::Assign(10, Rvalue::AddressOf(place_field(4, 0, WS_TOTAL_SUPPLY))),
                Statement::Assign(11, Rvalue::AddressOf(place_field(4, 0, WS_USER_SHARES))),
                Statement::Assign(12, Rvalue::AddressOf(place_field(4, 0, WS_VIRTUAL_SHARES))),
                Statement::Call(
                    13,
                    FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
                    vec![
                        Operand::Copy(5),
                        Operand::Constant(Ty::Int(IntTy::U32), assets_key_len),
                        Operand::Copy(9),
                    ],
                ),
                Statement::Call(
                    13,
                    FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
                    vec![
                        Operand::Copy(6),
                        Operand::Constant(Ty::Int(IntTy::U32), supply_key_len),
                        Operand::Copy(10),
                    ],
                ),
                Statement::Call(
                    13,
                    FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
                    vec![
                        Operand::Copy(7),
                        Operand::Constant(Ty::Int(IntTy::U32), user_key_len),
                        Operand::Copy(11),
                    ],
                ),
                Statement::Call(
                    13,
                    FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
                    vec![
                        Operand::Copy(8),
                        Operand::Constant(Ty::Int(IntTy::U32), vshares_key_len),
                        Operand::Copy(12),
                    ],
                ),
                Statement::Call(
                    13,
                    FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                    vec![Operand::Copy(9), Operand::Copy(3)],
                ),
            ],
        ),
    ];
    body.extend(pack_fixed_descriptor_stmts(0, 32, 14, 15));

    Function {
        id: ID_FN_WARMUP_VIEW,
        name: "c_warmup_view".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_VAULT_WORKSPACE, Vec::new())],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 2: bad_len
            Ty::RawPointer,      // 3: input_ref
            Ty::RawPointer,      // 4: ws_ptr
            Ty::RawPointer,      // 5: k_assets
            Ty::RawPointer,      // 6: k_supply
            Ty::RawPointer,      // 7: k_user
            Ty::RawPointer,      // 8: k_vshares
            Ty::RawPointer,      // 9: p_total_assets
            Ty::RawPointer,      // 10: p_total_supply
            Ty::RawPointer,      // 11: p_user_shares
            Ty::RawPointer,      // 12: p_virtual_shares
            Ty::Unit,            // 13: unit_tmp
            Ty::Int(IntTy::U64), // 14: ptr64
            Ty::Int(IntTy::U64), // 15: return descriptor
        ],
        entry: Entry::Start,
        body,
    }
}

fn shared_u256_type_decls() -> Vec<Declaration> {
    let u256_slot_decl = Declaration {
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
    let muldiv_input_decl = Declaration {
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
    let event_pair_decl = Declaration {
        id: ID_TYPE_EVENT_PAIR_U256,
        name: "VaultEventPairU256".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
            },
            variants: vec![vec![Ty::Term(0); 2]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let workspace_decl = Declaration {
        id: ID_TYPE_VAULT_WORKSPACE,
        name: "VaultWorkspace".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
            },
            variants: vec![vec![Ty::Term(0); 12]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    vec![
        u256_slot_decl,
        muldiv_input_decl,
        event_pair_decl,
        workspace_decl,
    ]
}

struct LoweredMorphoU256Slice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    function_count: usize,
    code_bytes: usize,
    static_count: usize,
    key_lengths: [usize; 4],
}

fn build_lowered_morpho_u256_slice() -> LoweredMorphoU256Slice {
    let k_assets = scalar_key(fees::MODULE, "total_assets");
    let k_supply = scalar_key(share_token::MODULE, "total_supply");
    let k_user = map_key(share_token::MODULE, "balance_of", &ALICE_ADDR);
    let k_vshares = scalar_key(erc4626::MODULE, "virtual_shares");

    let (ty_k_assets, st_k_assets) = bytes_static_decls(
        ID_TYPE_KEY_ASSETS,
        ID_STATIC_KEY_ASSETS,
        "k_total_assets",
        &k_assets,
    );
    let (ty_k_supply, st_k_supply) = bytes_static_decls(
        ID_TYPE_KEY_SUPPLY,
        ID_STATIC_KEY_SUPPLY,
        "k_total_supply",
        &k_supply,
    );
    let (ty_k_user, st_k_user) = bytes_static_decls(
        ID_TYPE_KEY_USER,
        ID_STATIC_KEY_USER,
        "k_user_shares",
        &k_user,
    );
    let (ty_k_vshares, st_k_vshares) = bytes_static_decls(
        ID_TYPE_KEY_VSHARES,
        ID_STATIC_KEY_VSHARES,
        "k_virtual_shares",
        &k_vshares,
    );

    let mut declarations = shared_u256_type_decls();
    declarations.extend([
        ty_k_assets,
        st_k_assets,
        ty_k_supply,
        st_k_supply,
        ty_k_user,
        st_k_user,
        ty_k_vshares,
        st_k_vshares,
    ]);

    let program = MirProgram {
        functions: vec![
            build_deposit_fn(
                k_assets.len() as u64,
                k_supply.len() as u64,
                k_user.len() as u64,
                k_vshares.len() as u64,
            ),
            build_withdraw_fn(
                k_assets.len() as u64,
                k_supply.len() as u64,
                k_user.len() as u64,
                k_vshares.len() as u64,
            ),
            build_warmup_view_fn(
                k_assets.len() as u64,
                k_supply.len() as u64,
                k_user.len() as u64,
                k_vshares.len() as u64,
            ),
            build_muldiv256_helper(),
            build_read_u256_helper(),
            build_swap_u256_helper(),
            build_u256_add_checked_helper(),
            build_u256_lt_helper(),
            build_u256_sub_checked_helper(),
            build_write_u256_helper(),
        ],
        declarations,
        roots: vec![ID_FN_DEPOSIT, ID_FN_WITHDRAW, ID_FN_WARMUP_VIEW],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("full-width U256 Morpho MIR lowers cleanly");
    assert_eq!(lowered.image.functions.len(), 10);
    assert_eq!(
        lowered.entry_points,
        vec![FN_DEPOSIT_IDX, FN_WITHDRAW_IDX, FN_WARMUP_VIEW_IDX]
    );
    lowered.image.exports = vec![
        ExportEntry {
            selector_id: SEL_DEPOSIT,
            func_idx: FN_DEPOSIT_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_WITHDRAW,
            func_idx: FN_WITHDRAW_IDX,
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
        .expect("lowered U256 .rvm container must pass vm_interp::validate_bytecode");
    assert_eq!(validated.exports().len(), 3);
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered U256 .rvm container must pass manifest-free validation");
    let program_id = canonical_bytecode_hash(&bytecode).expect("canonical bytecode hash");

    LoweredMorphoU256Slice {
        bytecode,
        program_id,
        function_count: lowered.image.functions.len(),
        code_bytes: lowered.image.code.len(),
        static_count: lowered.image.statics.len(),
        key_lengths: [
            k_assets.len(),
            k_supply.len(),
            k_user.len(),
            k_vshares.len(),
        ],
    }
}

/// Seed both storage and asset port with identical full-width U256 Morpho V2 pre-state.
fn seed_vault_state_u256<S: VaultStorage>(storage: &mut S) -> MemoryAssetPort {
    let mut asset_port = MemoryAssetPort::new(ASSET_DECIMALS);
    erc4626::initialize(
        storage,
        &asset_port,
        ASSET_ADDR,
        "Morpho U256 Vault",
        "mvU256",
        INITIAL_NOW,
    )
    .expect("initialize morpho u256 vault");
    fees::set_total_assets(storage, INITIAL_TOTAL_ASSETS).expect("seed total_assets");
    share_token::create_shares(storage, ALICE_ADDR, INITIAL_ALICE_SHARES)
        .expect("seed alice shares");
    share_token::create_shares(storage, BOB_ADDR, INITIAL_BOB_SHARES).expect("seed bob shares");

    asset_port
        .mint(VAULT_ADDR, INITIAL_TOTAL_ASSETS)
        .expect("mint vault idle assets");
    asset_port
        .mint(ALICE_ADDR, INITIAL_ALICE_ASSETS)
        .expect("mint alice assets");
    asset_port.set_allowance(ALICE_ADDR, VAULT_ADDR, INITIAL_ALICE_ALLOWANCE);
    asset_port
}

fn run_vm_u256_entry(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    entry_fn: u32,
    raw_input: &[u8],
    budget: Gas,
) -> Result<(U256, [u8; 32], Gas), ErrorCode> {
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
            let raw: [u8; 32] = out_bytes
                .as_slice()
                .try_into()
                .map_err(|_| ErrorCode::BadLayout)?;
            Ok((U256::from_be_bytes(raw), raw, interp.gas.consumed()))
        }
        Err(RunError::Trap(vm_err)) => Err(vm_err.code()),
        Err(RunError::StepLimit) => Err(ErrorCode::OutOfGas),
    }
}

/// Execute full-width U256 deposit with staged `MemoryAssetPort::transfer_from`
/// and snapshot rollback on VM trap or storage-commit failure.
fn execute_staged_deposit_u256(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    asset_port: &mut MemoryAssetPort,
    caller: Address,
    assets: U256,
    budget: Gas,
) -> Result<(U256, [u8; 32], Gas), ErrorCode> {
    let asset_snapshot = asset_port.clone();
    if asset_port
        .transfer_from(VAULT_ADDR, caller, VAULT_ADDR, assets)
        .is_err()
    {
        *asset_port = asset_snapshot;
        return Err(ErrorCode::HostError);
    }

    let raw_input = assets.to_be_bytes();
    match run_vm_u256_entry(bytecode, host, FN_DEPOSIT_IDX, &raw_input, budget) {
        Ok((minted_shares, ret_bytes, gas_used)) => {
            let mut cs = host.take_change_set(&ret_bytes);
            if let Err(code) = host.commit_storage_changes(&mut cs) {
                *asset_port = asset_snapshot;
                host.finish_vm_failure(code);
                return Err(code);
            }
            host.finish_change_set(&cs);
            Ok((minted_shares, ret_bytes, gas_used))
        }
        Err(code) => {
            *asset_port = asset_snapshot;
            host.finish_vm_failure(code);
            Err(code)
        }
    }
}

/// Execute full-width U256 withdraw: run VM first, apply
/// `MemoryAssetPort::transfer` only after VM success, and roll back storage +
/// asset port atomically on any failure.
fn execute_staged_withdraw_u256(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    asset_port: &mut MemoryAssetPort,
    receiver: Address,
    assets: U256,
    budget: Gas,
) -> Result<(U256, [u8; 32], Gas), ErrorCode> {
    let raw_input = assets.to_be_bytes();
    match run_vm_u256_entry(bytecode, host, FN_WITHDRAW_IDX, &raw_input, budget) {
        Ok((burned_shares, ret_bytes, gas_used)) => {
            let mut cs = host.take_change_set(&ret_bytes);
            let asset_snapshot = asset_port.clone();
            if asset_port.transfer(VAULT_ADDR, receiver, assets).is_err() {
                *asset_port = asset_snapshot;
                host.finish_vm_failure(ErrorCode::HostError);
                return Err(ErrorCode::HostError);
            }
            if let Err(code) = host.commit_storage_changes(&mut cs) {
                *asset_port = asset_snapshot;
                host.finish_vm_failure(code);
                return Err(code);
            }
            host.finish_change_set(&cs);
            Ok((burned_shares, ret_bytes, gas_used))
        }
        Err(code) => {
            host.finish_vm_failure(code);
            Err(code)
        }
    }
}

fn expected_cold_vs_warm_delta(key_lengths: &[usize; 4]) -> Gas {
    let schedule = GasSchedule::v1();
    let limits = ResourceLimits::default_limits();
    let out_words = words32(32 + limits.max_storage_value_bytes);
    let cold = schedule.storage_read(false);
    let warm = schedule.storage_read(true);
    key_lengths
        .iter()
        .map(|&len| {
            let key_words = words32(len as u64);
            let cold_cost =
                cold.base + cold.per_32b_input * key_words + cold.per_32b_output * out_words;
            let warm_cost =
                warm.base + warm.per_32b_input * key_words + warm.per_32b_output * out_words;
            cold_cost - warm_cost
        })
        .sum()
}

fn encode_u256_event_pair(assets: U256, shares: U256) -> Vec<u8> {
    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(&assets.to_be_bytes());
    payload.extend_from_slice(&shares.to_be_bytes());
    encode_log_frame(&[], &payload)
}

#[test]
fn mir_lowerer_directly_lowers_muldiv256_and_precompile_syscalls() {
    // Regression test: `rattle_mir_lower::gate::HOST_SYSCALL_ALLOWLIST` admits
    // IDs 9 (`rattle_keccak256`), 10 (`rattle_ecrecover`), and 11
    // (`rattle_muldiv256`), lowering each directly to its exact `SYSCALL`
    // instruction without any placeholder or post-lowering bytecode patching.
    for (name, arity, expected_id) in [
        (b"rattle_keccak256".as_slice(), 3usize, v1::KECCAK256),
        (b"rattle_ecrecover".as_slice(), 3usize, v1::ECRECOVER),
        (b"rattle_muldiv256".as_slice(), 4usize, v1::MULDIV256),
    ] {
        let params = vec![Ty::Int(IntTy::U32); arity];
        let operands = (0..arity as u32).map(Operand::Copy).collect();
        let res_local = arity as u32;
        let program = MirProgram {
            functions: vec![Function {
                id: 1,
                name: "probe_precompile".to_string(),
                generics: Generics {
                    parameter_count: 0,
                    terms: Vec::new(),
                },
                parameters: params,
                result: Ty::Int(IntTy::U64),
                variables: vec![Ty::Int(IntTy::U64)],
                entry: Entry::Start,
                body: vec![
                    Statement::Assign(
                        res_local,
                        Rvalue::Intrinsic(Intrinsic::SystemCall(name.to_vec()), operands),
                    ),
                    Statement::Return(Operand::Copy(res_local)),
                ],
            }],
            declarations: Vec::new(),
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        let lowered = lower(&program).expect("allowlisted precompile syscall must lower directly");
        let syscall_offset = arity * 6;
        let expected_len = syscall_offset + 4 + 6 + 6 + 2;
        assert_eq!(lowered.image.code.len(), expected_len);
        let expected_instr = [
            (Opcode::Syscall.to_u16() & 0xFF) as u8,
            (Opcode::Syscall.to_u16() >> 8) as u8,
            (expected_id as u16 & 0xFF) as u8,
            (expected_id as u16 >> 8) as u8,
        ];
        assert_eq!(
            &lowered.image.code[syscall_offset..syscall_offset + 4],
            &expected_instr,
            "expected direct SYSCALL {expected_id} emission"
        );
        let bytes = lowered.encode();
        vm_interp::validate_bytecode(&bytes)
            .expect("directly lowered precompile syscall container must validate");
    }

    // Also verify the raw `h_raw_muldiv256` trampoline lowers directly to
    // `SYSCALL 11` (`MULDIV256`) at offset 24 of its 42-byte function slice.
    let caller_fn = Function {
        id: 1,
        name: "a_call_raw_muldiv256".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: Vec::new(),
        result: Ty::Int(IntTy::U64),
        variables: vec![Ty::Int(IntTy::U64)],
        entry: Entry::Start,
        body: vec![
            Statement::Call(
                0,
                FunctionRef::Function(ID_FN_RAW_MULDIV256, Vec::new()),
                vec![
                    Operand::Constant(Ty::RawPointer, 0),
                    Operand::Constant(Ty::Int(IntTy::U32), 96),
                    Operand::Constant(Ty::RawPointer, 0),
                    Operand::Constant(Ty::Int(IntTy::U32), 0),
                ],
            ),
            Statement::Return(Operand::Copy(0)),
        ],
    };
    let trampoline_program = MirProgram {
        functions: vec![caller_fn, build_raw_muldiv256_trampoline()],
        declarations: Vec::new(),
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let lowered_trampoline =
        lower(&trampoline_program).expect("raw muldiv256 trampoline must lower directly");
    let trampoline_meta = &lowered_trampoline.image.functions[1];
    let start = trampoline_meta.code_offset as usize;
    let end = start + trampoline_meta.code_len as usize;
    let trampoline_code = &lowered_trampoline.image.code[start..end];
    assert_eq!(trampoline_code.len(), 42);
    let expected_muldiv_instr = [
        (Opcode::Syscall.to_u16() & 0xFF) as u8,
        (Opcode::Syscall.to_u16() >> 8) as u8,
        (v1::MULDIV256 as u16 & 0xFF) as u8,
        (v1::MULDIV256 as u16 >> 8) as u8,
    ];
    assert_eq!(
        &trampoline_code[24..28],
        &expected_muldiv_instr,
        "expected direct SYSCALL 11 (MULDIV256) at offset 24 of h_raw_muldiv256"
    );
    vm_interp::validate_bytecode(&lowered_trampoline.encode())
        .expect("directly lowered h_raw_muldiv256 container must validate");

    // Unlisted syscall names remain rejected by the closed allowlist.
    let bad_program = MirProgram {
        functions: vec![Function {
            id: 1,
            name: "probe_unlisted".to_string(),
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            parameters: Vec::new(),
            result: Ty::Int(IntTy::U64),
            variables: vec![Ty::Int(IntTy::U64)],
            entry: Entry::Start,
            body: vec![
                Statement::Assign(
                    0,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_unlisted_precompile".to_vec()),
                        Vec::new(),
                    ),
                ),
                Statement::Return(Operand::Copy(0)),
            ],
        }],
        declarations: Vec::new(),
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    match lower(&bad_program).expect_err("unlisted syscall must stay gate-rejected") {
        LowerError::Gate(failure) => {
            assert_eq!(failure.reason, RejectionReason::SystemCallIntrinsic);
        }
        other => panic!("expected Gate(SystemCallIntrinsic), got {other:?}"),
    }
}

#[test]
fn lowered_morpho_u256_deposit_withdraw_matches_reference_oracle_and_measures_cold_warm_gas() {
    let slice = build_lowered_morpho_u256_slice();

    // Verify our test inputs genuinely exceed u64::MAX and exercise >256-bit intermediates.
    assert!(INITIAL_TOTAL_ASSETS > U256::from_u64(u64::MAX));
    assert!(DEPOSIT_ASSETS > U256::from_u64(u64::MAX));
    assert!(WITHDRAW_ASSETS > U256::from_u64(u64::MAX));
    let initial_supply = INITIAL_ALICE_SHARES
        .checked_add(INITIAL_BOB_SHARES)
        .expect("initial supply");
    assert!(initial_supply > U256::from_u128(u128::MAX));
    let virtual_shares = erc4626::virtual_shares_for_decimals(ASSET_DECIMALS);
    assert!(
        DEPOSIT_ASSETS
            .checked_mul(initial_supply.checked_add(virtual_shares).expect("sum"))
            .is_err(),
        "deposit intermediate product must overflow 256 bits (strictly requires 512-bit MULDIV256)"
    );

    // 1. Run the independent reference oracle (`rattle-morpho-v2::erc4626`).
    let mut ref_storage = MemoryStorage::new();
    let mut ref_asset = seed_vault_state_u256(&mut ref_storage);
    let mut ref_adapters = MockAdapterPort::new();
    let ref_registry = MockAdapterRegistry::default();
    let ref_gates = AllowAllPredicate;
    let ctx = VaultContextV1::new(VAULT_ADDR, INITIAL_NOW);

    let expected_minted_shares = erc4626::deposit(
        &mut ref_storage,
        &mut ref_asset,
        &mut ref_adapters,
        &ref_registry,
        &ref_gates,
        &ctx,
        &DepositRequestV1 {
            caller: ALICE_ADDR,
            on_behalf: ALICE_ADDR,
            assets: DEPOSIT_ASSETS,
        },
    )
    .expect("reference full-width deposit");
    erc4626::clear_first_total_assets(&mut ref_storage);

    let ref_after_deposit_assets = fees::total_assets(&ref_storage);
    let ref_after_deposit_supply = share_token::total_supply(&ref_storage);
    let ref_after_deposit_alice = share_token::balance_of(&ref_storage, ALICE_ADDR);
    assert!(expected_minted_shares > U256::from_u128(u128::MAX));
    assert_eq!(
        ref_after_deposit_assets,
        INITIAL_TOTAL_ASSETS
            .checked_add(DEPOSIT_ASSETS)
            .expect("ta + dep")
    );
    assert_eq!(
        ref_after_deposit_supply,
        initial_supply
            .checked_add(expected_minted_shares)
            .expect("sup + minted")
    );
    assert_eq!(
        ref_after_deposit_alice,
        INITIAL_ALICE_SHARES
            .checked_add(expected_minted_shares)
            .expect("alice + minted")
    );

    // Verify withdraw exercises strict ceiling rounding (mul_div_up == mul_div_down + 1).
    let withdraw_floor = WITHDRAW_ASSETS
        .mul_div_down(
            ref_after_deposit_supply
                .checked_add(virtual_shares)
                .expect("sup+vs"),
            ref_after_deposit_assets
                .checked_add(U256::ONE)
                .expect("ta+1"),
        )
        .expect("floor");
    let expected_burned_shares = erc4626::withdraw(
        &mut ref_storage,
        &mut ref_asset,
        &mut ref_adapters,
        &ref_registry,
        &ref_gates,
        &ctx,
        &WithdrawRequestV1 {
            caller: ALICE_ADDR,
            receiver: ALICE_ADDR,
            owner: ALICE_ADDR,
            assets: WITHDRAW_ASSETS,
        },
    )
    .expect("reference full-width withdraw");
    erc4626::clear_first_total_assets(&mut ref_storage);

    assert_eq!(
        expected_burned_shares,
        withdraw_floor.checked_add(U256::ONE).expect("floor + 1"),
        "withdraw vector must exercise non-zero remainder ceiling rounding"
    );
    assert!(expected_burned_shares > U256::from_u128(u128::MAX));

    let ref_after_withdraw_assets = fees::total_assets(&ref_storage);
    let ref_after_withdraw_supply = share_token::total_supply(&ref_storage);
    let ref_after_withdraw_alice = share_token::balance_of(&ref_storage, ALICE_ADDR);
    assert_eq!(
        ref_after_withdraw_assets,
        ref_after_deposit_assets
            .checked_sub(WITHDRAW_ASSETS)
            .expect("ta - wd")
    );
    assert_eq!(
        ref_after_withdraw_supply,
        ref_after_deposit_supply
            .checked_sub(expected_burned_shares)
            .expect("sup - burned")
    );
    assert_eq!(
        ref_after_withdraw_alice,
        ref_after_deposit_alice
            .checked_sub(expected_burned_shares)
            .expect("alice - burned")
    );

    // 2. COLD deposit (fresh NearHost / empty warm_keys against seeded pre-state).
    let cold_dep_kv = Rc::new(RefCell::new(KvState::default()));
    let mut cold_dep_view = NamespacedKvView::new(cold_dep_kv.clone(), slice.program_id);
    let mut cold_dep_port = seed_vault_state_u256(&mut cold_dep_view);
    let pre_deposit_entries = cold_dep_kv.borrow().entries.clone();
    let pre_deposit_port = cold_dep_port.clone();
    let mut cold_dep_host = NearHost::new(
        TestNearBackend::new(cold_dep_kv.clone()),
        slice.program_id,
        false,
    );

    let (vm_minted_cold, vm_minted_bytes_cold, cold_deposit_gas) = execute_staged_deposit_u256(
        &slice.bytecode,
        &mut cold_dep_host,
        &mut cold_dep_port,
        ALICE_ADDR,
        DEPOSIT_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("cold full-width deposit succeeds");
    assert_eq!(vm_minted_cold, expected_minted_shares);
    assert_eq!(vm_minted_bytes_cold, expected_minted_shares.to_be_bytes());
    assert_eq!(cold_dep_kv.borrow().muldiv_calls, 1);
    assert_ne!(cold_dep_kv.borrow().entries, pre_deposit_entries);
    assert_ne!(cold_dep_port, pre_deposit_port);
    assert_eq!(fees::total_assets(&cold_dep_view), ref_after_deposit_assets);
    assert_eq!(
        share_token::total_supply(&cold_dep_view),
        ref_after_deposit_supply
    );
    assert_eq!(
        share_token::balance_of(&cold_dep_view, ALICE_ADDR),
        ref_after_deposit_alice
    );
    assert_eq!(
        cold_dep_view.get(&scalar_key(fees::MODULE, "total_assets")),
        Some(ref_after_deposit_assets.to_be_bytes().to_vec())
    );
    assert_eq!(
        cold_dep_view.get(&scalar_key(share_token::MODULE, "total_supply")),
        Some(ref_after_deposit_supply.to_be_bytes().to_vec())
    );
    assert_eq!(
        cold_dep_view.get(&map_key(share_token::MODULE, "balance_of", &ALICE_ADDR)),
        Some(ref_after_deposit_alice.to_be_bytes().to_vec())
    );
    assert_eq!(
        cold_dep_port.raw_balance(ALICE_ADDR),
        INITIAL_ALICE_ASSETS
            .checked_sub(DEPOSIT_ASSETS)
            .expect("alice bal")
    );
    assert_eq!(
        cold_dep_port.raw_balance(VAULT_ADDR),
        ref_after_deposit_assets
    );
    assert_eq!(
        cold_dep_port.allowance(ALICE_ADDR, VAULT_ADDR),
        INITIAL_ALICE_ALLOWANCE
            .checked_sub(DEPOSIT_ASSETS)
            .expect("allowance")
    );
    assert_eq!(
        cold_dep_kv.borrow().logs,
        vec![encode_u256_event_pair(
            DEPOSIT_ASSETS,
            expected_minted_shares
        )]
    );

    // 3. WARM deposit (same pre-state, warmed via read-only `c_warmup_view` on the same NearHost).
    let warm_dep_kv = Rc::new(RefCell::new(KvState::default()));
    let mut warm_dep_view = NamespacedKvView::new(warm_dep_kv.clone(), slice.program_id);
    let mut warm_dep_port = seed_vault_state_u256(&mut warm_dep_view);
    let mut warm_dep_host = NearHost::new(
        TestNearBackend::new(warm_dep_kv.clone()),
        slice.program_id,
        false,
    );
    let (warmed_assets, warmed_assets_bytes, warmup_gas) = run_vm_u256_entry(
        &slice.bytecode,
        &mut warm_dep_host,
        FN_WARMUP_VIEW_IDX,
        &[0u8; 32],
        VM_GAS_BUDGET,
    )
    .expect("warmup view succeeds");
    assert_eq!(warmed_assets, INITIAL_TOTAL_ASSETS);
    assert_eq!(warmed_assets_bytes, INITIAL_TOTAL_ASSETS.to_be_bytes());
    assert_eq!(warm_dep_kv.borrow().muldiv_calls, 0);

    let (vm_minted_warm, vm_minted_bytes_warm, warm_deposit_gas) = execute_staged_deposit_u256(
        &slice.bytecode,
        &mut warm_dep_host,
        &mut warm_dep_port,
        ALICE_ADDR,
        DEPOSIT_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("warm full-width deposit succeeds");
    assert_eq!(vm_minted_warm, expected_minted_shares);
    assert_eq!(vm_minted_bytes_warm, expected_minted_shares.to_be_bytes());
    assert_eq!(warm_dep_kv.borrow().muldiv_calls, 1);
    assert_eq!(warm_dep_kv.borrow().entries, cold_dep_kv.borrow().entries);
    assert_eq!(warm_dep_port, cold_dep_port);

    // 4. COLD withdraw (fresh NearHost against post-deposit state).
    let post_deposit_entries = cold_dep_kv.borrow().entries.clone();
    let cold_wd_kv = Rc::new(RefCell::new(KvState {
        entries: post_deposit_entries.clone(),
        ..Default::default()
    }));
    let cold_wd_view = NamespacedKvView::new(cold_wd_kv.clone(), slice.program_id);
    let mut cold_wd_port = cold_dep_port.clone();
    let mut cold_wd_host = NearHost::new(
        TestNearBackend::new(cold_wd_kv.clone()),
        slice.program_id,
        false,
    );

    let (vm_burned_cold, vm_burned_bytes_cold, cold_withdraw_gas) = execute_staged_withdraw_u256(
        &slice.bytecode,
        &mut cold_wd_host,
        &mut cold_wd_port,
        ALICE_ADDR,
        WITHDRAW_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("cold full-width withdraw succeeds");
    assert_eq!(vm_burned_cold, expected_burned_shares);
    assert_eq!(vm_burned_bytes_cold, expected_burned_shares.to_be_bytes());
    assert_eq!(cold_wd_kv.borrow().muldiv_calls, 1);
    assert_ne!(cold_wd_kv.borrow().entries, post_deposit_entries);
    assert_ne!(cold_wd_port, cold_dep_port);
    assert_eq!(fees::total_assets(&cold_wd_view), ref_after_withdraw_assets);
    assert_eq!(
        share_token::total_supply(&cold_wd_view),
        ref_after_withdraw_supply
    );
    assert_eq!(
        share_token::balance_of(&cold_wd_view, ALICE_ADDR),
        ref_after_withdraw_alice
    );
    assert_eq!(cold_wd_port, ref_asset);
    assert_eq!(
        cold_wd_kv.borrow().logs,
        vec![encode_u256_event_pair(
            WITHDRAW_ASSETS,
            expected_burned_shares
        )]
    );

    // 5. WARM withdraw: both back-to-back on the deposit-warmed host and on a
    // separate host warmed via `c_warmup_view` yield identical gas and state.
    let (vm_burned_warm, vm_burned_bytes_warm, warm_withdraw_gas) = execute_staged_withdraw_u256(
        &slice.bytecode,
        &mut warm_dep_host,
        &mut warm_dep_port,
        ALICE_ADDR,
        WITHDRAW_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("warm full-width withdraw succeeds");
    assert_eq!(vm_burned_warm, expected_burned_shares);
    assert_eq!(vm_burned_bytes_warm, expected_burned_shares.to_be_bytes());
    assert_eq!(warm_dep_kv.borrow().muldiv_calls, 2);
    assert_eq!(warm_dep_kv.borrow().entries, cold_wd_kv.borrow().entries);
    assert_eq!(warm_dep_port, ref_asset);

    let warm_wd_view_kv = Rc::new(RefCell::new(KvState {
        entries: post_deposit_entries,
        ..Default::default()
    }));
    let mut warm_wd_view_port = cold_dep_port.clone();
    let mut warm_wd_view_host = NearHost::new(
        TestNearBackend::new(warm_wd_view_kv.clone()),
        slice.program_id,
        false,
    );
    let (warmed_post_dep_assets, _, warmup_gas_2) = run_vm_u256_entry(
        &slice.bytecode,
        &mut warm_wd_view_host,
        FN_WARMUP_VIEW_IDX,
        &[0u8; 32],
        VM_GAS_BUDGET,
    )
    .expect("post-deposit warmup view");
    assert_eq!(warmed_post_dep_assets, ref_after_deposit_assets);
    assert_eq!(warmup_gas_2, warmup_gas);
    let (vm_burned_warm_2, _, warm_withdraw_gas_2) = execute_staged_withdraw_u256(
        &slice.bytecode,
        &mut warm_wd_view_host,
        &mut warm_wd_view_port,
        ALICE_ADDR,
        WITHDRAW_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("view-warmed full-width withdraw succeeds");
    assert_eq!(vm_burned_warm_2, expected_burned_shares);
    assert_eq!(warm_withdraw_gas_2, warm_withdraw_gas);
    assert_eq!(
        warm_wd_view_kv.borrow().entries,
        cold_wd_kv.borrow().entries
    );
    assert_eq!(warm_wd_view_port, ref_asset);

    // 6. Repeat COLD deposit on a fresh host to prove exact determinism.
    let cold_dep_kv_2 = Rc::new(RefCell::new(KvState::default()));
    let mut cold_dep_view_2 = NamespacedKvView::new(cold_dep_kv_2.clone(), slice.program_id);
    let mut cold_dep_port_2 = seed_vault_state_u256(&mut cold_dep_view_2);
    let mut cold_dep_host_2 = NearHost::new(
        TestNearBackend::new(cold_dep_kv_2.clone()),
        slice.program_id,
        false,
    );
    let (vm_minted_cold_2, _, cold_deposit_gas_2) = execute_staged_deposit_u256(
        &slice.bytecode,
        &mut cold_dep_host_2,
        &mut cold_dep_port_2,
        ALICE_ADDR,
        DEPOSIT_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("second cold deposit");
    assert_eq!(vm_minted_cold_2, vm_minted_cold);
    assert_eq!(cold_deposit_gas_2, cold_deposit_gas);

    // 7. Verify warm < cold, exact `gas-v1` cold-vs-warm storage delta, and pinned deterministic values.
    let expected_delta = expected_cold_vs_warm_delta(&slice.key_lengths);
    let schedule = GasSchedule::v1();
    let muldiv_entry = schedule
        .syscall(v1::MULDIV256)
        .expect("muldiv256 gas entry");
    let computed_muldiv_cost = schedule.syscall_dispatch_base()
        + muldiv_entry.base
        + muldiv_entry.per_32b_input * words32(v1::MULDIV256_INPUT_BYTES_V1)
        + muldiv_entry.per_32b_output * words32(v1::MULDIV256_OUTPUT_BYTES_V1);

    std::println!(
        "MORPHO_U256_SLICE_METRICS: rvm_bytes={} funcs={} code_bytes={} statics={} key_lens={:?}",
        slice.bytecode.len(),
        slice.function_count,
        slice.code_bytes,
        slice.static_count,
        slice.key_lengths,
    );
    std::println!(
        "MORPHO_U256_GAS_MEASUREMENTS: warmup_view={} deposit_cold={} deposit_warm={} withdraw_cold={} withdraw_warm={} expected_delta={} muldiv256_syscall={}",
        warmup_gas,
        cold_deposit_gas,
        warm_deposit_gas,
        cold_withdraw_gas,
        warm_withdraw_gas,
        expected_delta,
        computed_muldiv_cost,
    );

    assert_eq!(slice.bytecode.len(), PINNED_RVM_BYTES);
    assert_eq!(slice.code_bytes, PINNED_CODE_BYTES);
    assert!(warm_deposit_gas < cold_deposit_gas);
    assert!(warm_withdraw_gas < cold_withdraw_gas);
    assert_eq!(cold_deposit_gas - warm_deposit_gas, expected_delta);
    assert_eq!(cold_withdraw_gas - warm_withdraw_gas, expected_delta);
    assert_eq!(expected_delta, PINNED_COLD_WARM_DELTA_GAS);
    assert_eq!(warmup_gas, PINNED_WARMUP_VIEW_GAS);
    assert_eq!(cold_deposit_gas, PINNED_DEPOSIT_COLD_GAS);
    assert_eq!(warm_deposit_gas, PINNED_DEPOSIT_WARM_GAS);
    assert_eq!(cold_withdraw_gas, PINNED_WITHDRAW_COLD_GAS);
    assert_eq!(warm_withdraw_gas, PINNED_WITHDRAW_WARM_GAS);
    assert_eq!(computed_muldiv_cost, EXPECTED_MULDIV256_SYSCALL_GAS);
}

#[test]
fn failing_u256_paths_trap_and_roll_back_storage_and_asset_port() {
    let slice = build_lowered_morpho_u256_slice();

    // Seed baseline full-width state.
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut port = seed_vault_state_u256(&mut view);
    let initial_entries = kv.borrow().entries.clone();
    let initial_port = port.clone();

    // Case 1: Withdraw exceeds Alice's full-width share balance (while <= total_assets).
    // Alice owns ~44% of total_supply (~2.67 * 2^64 assets); withdrawing 4 * 2^64 must abort.
    {
        let excess_withdraw = u256_from_be_limbs([0, 0, 4, 0]);
        assert!(excess_withdraw < INITIAL_TOTAL_ASSETS);
        let calls_before = kv.borrow().muldiv_calls;
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            excess_withdraw,
            VM_GAS_BUDGET,
        )
        .expect_err("withdraw above user shares must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().muldiv_calls, calls_before + 1);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 2: Withdraw exceeds full-width total_assets -> UserAbort, zero state/port change.
    {
        let over_assets = INITIAL_TOTAL_ASSETS.checked_add(U256::ONE).expect("ta + 1");
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            over_assets,
            VM_GAS_BUDGET,
        )
        .expect_err("withdraw above total_assets must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 3: Deposit fails with OutOfGas after pre-staging full-width transfer_from.
    // Both balances AND finite allowance in MemoryAssetPort must roll back.
    {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            DEPOSIT_ASSETS,
            30_000, // enough to load, not enough for all storage reads + MULDIV256 + writes
        )
        .expect_err("tight budget deposit must trap OutOfGas");
        assert_eq!(err, ErrorCode::OutOfGas);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 4: Withdraw fails with OutOfGas -> storage and port unchanged.
    {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            WITHDRAW_ASSETS,
            30_000,
        )
        .expect_err("tight budget withdraw must trap OutOfGas");
        assert_eq!(err, ErrorCode::OutOfGas);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 5: Withdraw VM succeeds with full-width amount, then host
    // MemoryAssetPort::transfer fails (illiquid vault) -> buffered VM storage
    // writes and logs are discarded so storage and port remain unchanged.
    {
        let mut dry_port = MemoryAssetPort::new(ASSET_DECIMALS);
        dry_port
            .mint(VAULT_ADDR, u256_from_be_limbs([0, 0, 0, 100]))
            .expect("mint tiny vault balance");
        let dry_port_snapshot = dry_port.clone();

        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut dry_port,
            ALICE_ADDR,
            WITHDRAW_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect_err("illiquid vault transfer must fail and discard VM writes");
        assert_eq!(err, ErrorCode::HostError);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(dry_port, dry_port_snapshot);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 6: Malformed entry input length (8 bytes instead of 32 bytes) -> UserAbort.
    {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = run_vm_u256_entry(
            &slice.bytecode,
            &mut host,
            FN_DEPOSIT_IDX,
            &1234u64.to_be_bytes(),
            VM_GAS_BUDGET,
        )
        .expect_err("short entry input must abort");
        host.finish_vm_failure(err);
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 7: MULDIV256 status 2 (quotient >= 2^256 overflow) -> guest aborts
    // UserAbort and rolls back both storage and pre-staged asset transfer.
    {
        let ovf_kv = Rc::new(RefCell::new(KvState::default()));
        let mut ovf_view = NamespacedKvView::new(ovf_kv.clone(), slice.program_id);
        let mut ovf_port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut ovf_view,
            &ovf_port,
            ASSET_ADDR,
            "Overflow Vault",
            "mvOVF",
            INITIAL_NOW,
        )
        .expect("init ovf vault");
        // total_assets = 0 => denom = 1; total_supply = 2^252; deposit assets = 32 => 32 * 2^252 = 2^257 >= 2^256.
        let huge_supply = u256_from_be_limbs([1u64 << 60, 0, 0, 0]);
        share_token::create_shares(&mut ovf_view, ALICE_ADDR, huge_supply).expect("seed supply");
        let dep = U256::from_u64(32);
        ovf_port.mint(ALICE_ADDR, dep).expect("mint");
        ovf_port.set_allowance(ALICE_ADDR, VAULT_ADDR, dep);

        let snap_entries = ovf_kv.borrow().entries.clone();
        let snap_port = ovf_port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(ovf_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut ovf_port,
            ALICE_ADDR,
            dep,
            VM_GAS_BUDGET,
        )
        .expect_err("MULDIV256 quotient overflow (status 2) must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(ovf_kv.borrow().muldiv_calls, 1);
        assert_eq!(ovf_kv.borrow().entries, snap_entries);
        assert_eq!(ovf_port, snap_port);
        assert!(ovf_kv.borrow().logs.is_empty());
    }

    // Case 8: 256-bit addition overflow (`total_supply + virtual_shares > U256::MAX`)
    // traps `ErrorCode::Overflow` (207) and rolls back storage + asset port.
    {
        let add_ovf_kv = Rc::new(RefCell::new(KvState::default()));
        let mut add_ovf_view = NamespacedKvView::new(add_ovf_kv.clone(), slice.program_id);
        let mut add_ovf_port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut add_ovf_view,
            &add_ovf_port,
            ASSET_ADDR,
            "AddOvf Vault",
            "mvADD",
            INITIAL_NOW,
        )
        .expect("init add_ovf vault");
        share_token::create_shares(&mut add_ovf_view, ALICE_ADDR, U256::MAX)
            .expect("seed max supply");
        let dep = u256_from_be_limbs([0, 0, 1, 0]);
        add_ovf_port.mint(ALICE_ADDR, dep).expect("mint");
        add_ovf_port.set_allowance(ALICE_ADDR, VAULT_ADDR, dep);

        let snap_entries = add_ovf_kv.borrow().entries.clone();
        let snap_port = add_ovf_port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(add_ovf_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut add_ovf_port,
            ALICE_ADDR,
            dep,
            VM_GAS_BUDGET,
        )
        .expect_err("256-bit total_supply + virtual_shares overflow must trap Overflow");
        assert_eq!(err, ErrorCode::Overflow);
        assert_eq!(add_ovf_kv.borrow().muldiv_calls, 0);
        assert_eq!(add_ovf_kv.borrow().entries, snap_entries);
        assert_eq!(add_ovf_port, snap_port);
        assert!(add_ovf_kv.borrow().logs.is_empty());
    }

    // Case 9: `_totalAssets` exceeding Morpho V2's `u128::MAX` ceiling aborts
    // (`UserAbort`, matching `erc4626::deposit` `CastOverflow` / `ArithmeticOverflow`)
    // and rolls back storage + asset port.
    {
        let u128_kv = Rc::new(RefCell::new(KvState::default()));
        let mut u128_view = NamespacedKvView::new(u128_kv.clone(), slice.program_id);
        let mut u128_port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut u128_view,
            &u128_port,
            ASSET_ADDR,
            "U128 Cap Vault",
            "mvU128",
            INITIAL_NOW,
        )
        .expect("init u128 vault");
        fees::set_total_assets(&mut u128_view, U256::from_u128(u128::MAX))
            .expect("seed u128::MAX total_assets");
        let dep = U256::ONE;
        u128_port.mint(ALICE_ADDR, dep).expect("mint");
        u128_port.set_allowance(ALICE_ADDR, VAULT_ADDR, dep);

        let snap_entries = u128_kv.borrow().entries.clone();
        let snap_port = u128_port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(u128_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut u128_port,
            ALICE_ADDR,
            dep,
            VM_GAS_BUDGET,
        )
        .expect_err("total_assets > u128::MAX must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(u128_kv.borrow().muldiv_calls, 1);
        assert_eq!(u128_kv.borrow().entries, snap_entries);
        assert_eq!(u128_port, snap_port);
        assert!(u128_kv.borrow().logs.is_empty());
    }

    // Case 10: Storage commit failure (`commit_storage_changes` returns
    // `StorageFault`) after a successful full-width VM deposit rolls back both
    // storage and the pre-staged `MemoryAssetPort` transfer/allowance.
    {
        kv.borrow_mut().fail_storage_writes = true;
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            DEPOSIT_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect_err("storage commit failure must abort and roll back asset port");
        kv.borrow_mut().fail_storage_writes = false;
        assert_eq!(err, ErrorCode::StorageFault);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }
}

#[test]
fn muldiv256_mir_helper_aborts_on_status_1_divzero_and_status_2_overflow() {
    // Minimal lowered MIR program exercising `h_muldiv256` directly against
    // raw 96-byte `(a || y || d)` input to verify both status 1 (div-by-zero)
    // and status 2 (quotient overflow) abort cleanly with `UserAbort`.
    let mut entry_body = vec![
        Statement::Assign(
            2,
            Rvalue::Binary(
                BinaryOp::Ne,
                Ty::Int(IntTy::U32),
                Operand::Copy(1),
                Operand::Constant(Ty::Int(IntTy::U32), 96),
            ),
        ),
        Statement::Cond(
            Operand::Copy(2),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        raw_ptr_from_u32_stmt(3, 0),
        Statement::WithStorage(
            4,
            Ty::Term(0),
            vec![Statement::WithStorage(
                5,
                Ty::Term(1),
                vec![
                    Statement::Assign(6, Rvalue::AddressOf(place_field(3, 0, 0))),
                    Statement::Assign(7, Rvalue::AddressOf(place_field(3, 0, 1))),
                    Statement::Assign(8, Rvalue::AddressOf(place_field(3, 0, 2))),
                    Statement::Assign(9, Rvalue::AddressOf(place_field(4, 0, 0))),
                    Statement::Assign(10, Rvalue::AddressOf(place_field(4, 0, 1))),
                    Statement::Assign(11, Rvalue::AddressOf(place_field(4, 0, 2))),
                    Statement::Call(
                        12,
                        FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                        vec![Operand::Copy(6), Operand::Copy(9)],
                    ),
                    Statement::Call(
                        12,
                        FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                        vec![Operand::Copy(7), Operand::Copy(10)],
                    ),
                    Statement::Call(
                        12,
                        FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                        vec![Operand::Copy(8), Operand::Copy(11)],
                    ),
                    Statement::Call(
                        12,
                        FunctionRef::Function(ID_FN_MULDIV256, Vec::new()),
                        vec![
                            Operand::Copy(9),
                            Operand::Copy(10),
                            Operand::Copy(11),
                            Operand::Copy(5),
                            Operand::Constant(Ty::Int(IntTy::U32), 1),
                        ],
                    ),
                    Statement::Call(
                        12,
                        FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                        vec![Operand::Copy(5), Operand::Copy(3)],
                    ),
                ],
            )],
        ),
    ];
    entry_body.extend(pack_fixed_descriptor_stmts(0, 32, 13, 14));

    let entry_fn = Function {
        id: 1,
        name: "a_muldiv_entry".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![
                Term::Named(ID_TYPE_MULDIV_INPUT, Vec::new()),
                Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
            ],
        },
        parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::Bool,            // 2: bad_len
            Ty::RawPointer,      // 3: input_ref
            Ty::RawPointer,      // 4: ws_in (MulDivInput native)
            Ty::RawPointer,      // 5: ws_out (U256Slot native)
            Ty::RawPointer,      // 6: raw_a
            Ty::RawPointer,      // 7: raw_y
            Ty::RawPointer,      // 8: raw_d
            Ty::RawPointer,      // 9: nat_a
            Ty::RawPointer,      // 10: nat_y
            Ty::RawPointer,      // 11: nat_d
            Ty::Unit,            // 12: unit_tmp
            Ty::Int(IntTy::U64), // 13: ptr64
            Ty::Int(IntTy::U64), // 14: return descriptor
        ],
        entry: Entry::Start,
        body: entry_body,
    };

    let program = MirProgram {
        functions: vec![entry_fn, build_muldiv256_helper(), build_swap_u256_helper()],
        declarations: shared_u256_type_decls(),
        roots: vec![1],
        target: TargetProfile::RATTLE_VM_V1,
    };
    let lowered = lower(&program).expect("muldiv probe lowers directly");
    let bytecode = lowered.encode();
    vm_interp::validate_bytecode(&bytecode).expect("valid muldiv probe rvm");

    let pack_96 = |a: U256, y: U256, d: U256| -> [u8; 96] {
        let mut buf = [0u8; 96];
        buf[0..32].copy_from_slice(&a.to_be_bytes());
        buf[32..64].copy_from_slice(&y.to_be_bytes());
        buf[64..96].copy_from_slice(&d.to_be_bytes());
        buf
    };

    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), [0x77; 32], false);

    // Status 0 (success): MAX * MAX / MAX = MAX.
    let (q, _, _) = run_vm_u256_entry(
        &bytecode,
        &mut host,
        0,
        &pack_96(U256::MAX, U256::MAX, U256::MAX),
        VM_GAS_BUDGET,
    )
    .expect("MAX*MAX/MAX succeeds");
    assert_eq!(q, U256::MAX);

    // Status 1 (division by zero): 7 * 9 / 0 -> UserAbort.
    let err_div0 = run_vm_u256_entry(
        &bytecode,
        &mut host,
        0,
        &pack_96(U256::from_u64(7), U256::from_u64(9), U256::ZERO),
        VM_GAS_BUDGET,
    )
    .expect_err("status 1 div-by-zero must abort");
    assert_eq!(err_div0, ErrorCode::UserAbort);

    // Status 2 (overflow): MAX * 2 / 1 -> UserAbort.
    let err_ovf = run_vm_u256_entry(
        &bytecode,
        &mut host,
        0,
        &pack_96(U256::MAX, U256::from_u64(2), U256::ONE),
        VM_GAS_BUDGET,
    )
    .expect_err("status 2 overflow must abort");
    assert_eq!(err_ovf, ErrorCode::UserAbort);

    assert_eq!(kv.borrow().muldiv_calls, 3);
}

#[test]
fn zero_amount_and_dust_rounding_match_reference_oracle_and_rollback_hostile_dust_withdraw() {
    let slice = build_lowered_morpho_u256_slice();

    // 1. Zero-amount deposit and withdraw against seeded full-width state:
    //    both succeed as exact no-ops on balances/supply/allowance and match `erc4626`.
    {
        let mut ref_storage = MemoryStorage::new();
        let mut ref_asset = seed_vault_state_u256(&mut ref_storage);
        let mut ref_adapters = MockAdapterPort::new();
        let ref_registry = MockAdapterRegistry::default();
        let ref_gates = AllowAllPredicate;
        let ctx = VaultContextV1::new(VAULT_ADDR, INITIAL_NOW);

        let ref_dep_zero = erc4626::deposit(
            &mut ref_storage,
            &mut ref_asset,
            &mut ref_adapters,
            &ref_registry,
            &ref_gates,
            &ctx,
            &DepositRequestV1 {
                caller: ALICE_ADDR,
                on_behalf: ALICE_ADDR,
                assets: U256::ZERO,
            },
        )
        .expect("reference zero deposit");
        erc4626::clear_first_total_assets(&mut ref_storage);
        assert_eq!(ref_dep_zero, U256::ZERO);

        let ref_wd_zero = erc4626::withdraw(
            &mut ref_storage,
            &mut ref_asset,
            &mut ref_adapters,
            &ref_registry,
            &ref_gates,
            &ctx,
            &WithdrawRequestV1 {
                caller: ALICE_ADDR,
                receiver: ALICE_ADDR,
                owner: ALICE_ADDR,
                assets: U256::ZERO,
            },
        )
        .expect("reference zero withdraw");
        erc4626::clear_first_total_assets(&mut ref_storage);
        assert_eq!(ref_wd_zero, U256::ZERO);

        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = seed_vault_state_u256(&mut view);
        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);

        let (vm_dep_zero, _, _) = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            U256::ZERO,
            VM_GAS_BUDGET,
        )
        .expect("VM zero deposit");
        assert_eq!(vm_dep_zero, U256::ZERO);
        assert_eq!(kv.borrow().muldiv_calls, 1);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);

        let (vm_wd_zero, _, _) = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            U256::ZERO,
            VM_GAS_BUDGET,
        )
        .expect("VM zero withdraw");
        assert_eq!(vm_wd_zero, U256::ZERO);
        assert_eq!(kv.borrow().muldiv_calls, 2);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert_eq!(port, ref_asset);
        assert_eq!(fees::total_assets(&view), fees::total_assets(&ref_storage));
        assert_eq!(
            share_token::total_supply(&view),
            share_token::total_supply(&ref_storage)
        );
        assert_eq!(
            share_token::balance_of(&view, ALICE_ADDR),
            share_token::balance_of(&ref_storage, ALICE_ADDR)
        );
        assert_eq!(
            kv.borrow().logs,
            vec![
                encode_u256_event_pair(U256::ZERO, U256::ZERO),
                encode_u256_event_pair(U256::ZERO, U256::ZERO),
            ]
        );
    }

    // 2. Dust rounding asymmetry:
    //    `total_assets = 10_000_000_000_000 (1e13)`, `total_supply = 0`,
    //    `virtual_shares = 1_000_000_000_000 (1e12)`.
    //    - Deposit `assets = 1`: floor(1 * 1e12 / (1e13 + 1)) == 0 shares (rounds down).
    //    - Withdraw `assets = 1`: ceil(1 * 1e12 / (1e13 + 2)) == 1 share (rounds up),
    //      so Alice with 0 shares aborts and rolls back VM storage + MemoryAssetPort,
    //      while Alice with 1 share burns exactly 1 share and matches `erc4626::withdraw`.
    {
        let initial_dust_assets = U256::from_u64(10_000_000_000_000);
        let seed_dust = |storage: &mut dyn VaultStorage| -> MemoryAssetPort {
            let mut asset_port = MemoryAssetPort::new(ASSET_DECIMALS);
            erc4626::initialize(
                storage,
                &asset_port,
                ASSET_ADDR,
                "Dust Vault",
                "mvDUST",
                INITIAL_NOW,
            )
            .expect("init dust vault");
            fees::set_total_assets(storage, initial_dust_assets).expect("seed dust assets");
            asset_port
                .mint(VAULT_ADDR, initial_dust_assets)
                .expect("mint vault dust");
            asset_port
                .mint(ALICE_ADDR, U256::from_u64(10))
                .expect("mint alice dust");
            asset_port.set_allowance(ALICE_ADDR, VAULT_ADDR, U256::from_u64(10));
            asset_port
        };

        let mut ref_storage = MemoryStorage::new();
        let mut ref_asset = seed_dust(&mut ref_storage);
        let mut ref_adapters = MockAdapterPort::new();
        let ref_registry = MockAdapterRegistry::default();
        let ref_gates = AllowAllPredicate;
        let ctx = VaultContextV1::new(VAULT_ADDR, INITIAL_NOW);

        let ref_dust_minted = erc4626::deposit(
            &mut ref_storage,
            &mut ref_asset,
            &mut ref_adapters,
            &ref_registry,
            &ref_gates,
            &ctx,
            &DepositRequestV1 {
                caller: ALICE_ADDR,
                on_behalf: ALICE_ADDR,
                assets: U256::ONE,
            },
        )
        .expect("reference dust deposit rounds down to 0 shares");
        erc4626::clear_first_total_assets(&mut ref_storage);
        assert_eq!(ref_dust_minted, U256::ZERO);

        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = seed_dust(&mut view);
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);

        let (vm_dust_minted, _, _) = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect("VM dust deposit succeeds with 0 minted shares");
        assert_eq!(vm_dust_minted, U256::ZERO);
        assert_eq!(fees::total_assets(&view), fees::total_assets(&ref_storage));
        assert_eq!(share_token::total_supply(&view), U256::ZERO);
        assert_eq!(share_token::balance_of(&view, ALICE_ADDR), U256::ZERO);
        assert_eq!(port, ref_asset);

        // Hostile dust withdraw: Alice has 0 shares, ceil rounds up to 1 share -> must abort.
        let ref_wd_err = erc4626::withdraw(
            &mut ref_storage,
            &mut ref_asset,
            &mut ref_adapters,
            &ref_registry,
            &ref_gates,
            &ctx,
            &WithdrawRequestV1 {
                caller: ALICE_ADDR,
                receiver: ALICE_ADDR,
                owner: ALICE_ADDR,
                assets: U256::ONE,
            },
        )
        .expect_err("reference dust withdraw with 0 shares must fail");
        assert_eq!(ref_wd_err, VaultError::InsufficientBalance);

        let post_dep_entries = kv.borrow().entries.clone();
        let post_dep_port = port.clone();
        let logs_before = kv.borrow().logs.len();
        let calls_before = kv.borrow().muldiv_calls;
        let vm_wd_err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect_err("VM dust withdraw with 0 shares must abort");
        assert_eq!(vm_wd_err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().muldiv_calls, calls_before + 1);
        assert_eq!(kv.borrow().entries, post_dep_entries);
        assert_eq!(port, post_dep_port);
        assert_eq!(kv.borrow().logs.len(), logs_before);

        // Give Alice exactly 1 share -> dust withdraw of 1 asset succeeds and burns 1 share.
        share_token::create_shares(&mut ref_storage, ALICE_ADDR, U256::ONE).expect("ref 1 share");
        share_token::create_shares(&mut view, ALICE_ADDR, U256::ONE).expect("vm 1 share");
        let ref_burned = erc4626::withdraw(
            &mut ref_storage,
            &mut ref_asset,
            &mut ref_adapters,
            &ref_registry,
            &ref_gates,
            &ctx,
            &WithdrawRequestV1 {
                caller: ALICE_ADDR,
                receiver: ALICE_ADDR,
                owner: ALICE_ADDR,
                assets: U256::ONE,
            },
        )
        .expect("reference dust withdraw with 1 share");
        erc4626::clear_first_total_assets(&mut ref_storage);
        assert_eq!(ref_burned, U256::ONE);

        let (vm_burned, _, _) = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect("VM dust withdraw with 1 share");
        assert_eq!(vm_burned, U256::ONE);
        assert_eq!(fees::total_assets(&view), fees::total_assets(&ref_storage));
        assert_eq!(share_token::total_supply(&view), U256::ZERO);
        assert_eq!(share_token::balance_of(&view, ALICE_ADDR), U256::ZERO);
        assert_eq!(port, ref_asset);
    }
}

#[test]
fn insufficient_allowance_balance_supply_assets_and_u128_withdraw_cap_rollback() {
    let slice = build_lowered_morpho_u256_slice();

    // Subcase A: Deposit with insufficient asset allowance (balance >= assets, allowance < assets).
    {
        let mut ref_storage = MemoryStorage::new();
        let mut ref_asset = seed_vault_state_u256(&mut ref_storage);
        let short_allowance = DEPOSIT_ASSETS.checked_sub(U256::ONE).expect("dep - 1");
        ref_asset.set_allowance(ALICE_ADDR, VAULT_ADDR, short_allowance);
        let mut ref_adapters = MockAdapterPort::new();
        let ref_registry = MockAdapterRegistry::default();
        let ref_gates = AllowAllPredicate;
        let ctx = VaultContextV1::new(VAULT_ADDR, INITIAL_NOW);
        assert_eq!(
            erc4626::deposit(
                &mut ref_storage,
                &mut ref_asset,
                &mut ref_adapters,
                &ref_registry,
                &ref_gates,
                &ctx,
                &DepositRequestV1 {
                    caller: ALICE_ADDR,
                    on_behalf: ALICE_ADDR,
                    assets: DEPOSIT_ASSETS,
                },
            ),
            Err(VaultError::InsufficientAllowance)
        );

        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = seed_vault_state_u256(&mut view);
        port.set_allowance(ALICE_ADDR, VAULT_ADDR, short_allowance);
        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);

        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            DEPOSIT_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect_err("insufficient allowance deposit must fail");
        assert_eq!(err, ErrorCode::HostError);
        assert_eq!(kv.borrow().muldiv_calls, 0);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Subcase B: Deposit with insufficient asset balance (allowance >= assets, balance < assets).
    {
        let mut ref_storage = MemoryStorage::new();
        let mut ref_asset = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut ref_storage,
            &ref_asset,
            ASSET_ADDR,
            "LowBal Vault",
            "mvLOW",
            INITIAL_NOW,
        )
        .expect("init");
        let short_balance = DEPOSIT_ASSETS.checked_sub(U256::ONE).expect("dep - 1");
        ref_asset.mint(ALICE_ADDR, short_balance).expect("mint");
        ref_asset.set_allowance(ALICE_ADDR, VAULT_ADDR, INITIAL_ALICE_ALLOWANCE);
        let mut ref_adapters = MockAdapterPort::new();
        let ref_registry = MockAdapterRegistry::default();
        let ref_gates = AllowAllPredicate;
        let ctx = VaultContextV1::new(VAULT_ADDR, INITIAL_NOW);
        assert_eq!(
            erc4626::deposit(
                &mut ref_storage,
                &mut ref_asset,
                &mut ref_adapters,
                &ref_registry,
                &ref_gates,
                &ctx,
                &DepositRequestV1 {
                    caller: ALICE_ADDR,
                    on_behalf: ALICE_ADDR,
                    assets: DEPOSIT_ASSETS,
                },
            ),
            Err(VaultError::InsufficientBalance)
        );

        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut view,
            &port,
            ASSET_ADDR,
            "LowBal Vault",
            "mvLOW",
            INITIAL_NOW,
        )
        .expect("init");
        port.mint(ALICE_ADDR, short_balance).expect("mint");
        port.set_allowance(ALICE_ADDR, VAULT_ADDR, INITIAL_ALICE_ALLOWANCE);
        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);

        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            DEPOSIT_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect_err("insufficient balance deposit must fail");
        assert_eq!(err, ErrorCode::HostError);
        assert_eq!(kv.borrow().muldiv_calls, 0);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Subcase C: Withdraw reaching the `total_supply < burned_shares` guard
    //            (desynced storage where `user_shares >= burned_shares` but `total_supply < burned_shares`).
    {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut view,
            &port,
            ASSET_ADDR,
            "SupplyGuard Vault",
            "mvSUP",
            INITIAL_NOW,
        )
        .expect("init");
        fees::set_total_assets(&mut view, U256::from_u64(1_000)).expect("ta");
        port.mint(VAULT_ADDR, U256::from_u64(1_000)).expect("mint");
        // Write user_shares = 1e13 directly while total_supply = 100.
        // Withdraw of assets = 1 => burned_shares = ceil(1 * (100 + 1e12) / 1001) > 100 and <= 1e13.
        view.put(
            &map_key(share_token::MODULE, "balance_of", &ALICE_ADDR),
            &U256::from_u64(10_000_000_000_000).to_be_bytes(),
        );
        view.put(
            &scalar_key(share_token::MODULE, "total_supply"),
            &U256::from_u64(100).to_be_bytes(),
        );
        let expected_burned = U256::ONE
            .mul_div_up(
                U256::from_u64(100)
                    .checked_add(erc4626::virtual_shares_for_decimals(ASSET_DECIMALS))
                    .expect("sum"),
                U256::from_u64(1_001),
            )
            .expect("burned");
        assert!(expected_burned > U256::from_u64(100));
        assert!(expected_burned <= U256::from_u64(10_000_000_000_000));
        assert_eq!(
            share_token::delete_shares(&mut view, ALICE_ADDR, expected_burned),
            Err(VaultError::ArithmeticOverflow)
        );

        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect_err("withdraw exceeding total_supply must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().muldiv_calls, 1);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Subcase D: Withdraw reaching the `total_assets < assets` guard directly
    //            (`virtual_shares == 0`, `user_shares == total_supply == burned_shares`,
    //            so the first two guards pass and the third solvency guard fires).
    {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut view,
            &port,
            ASSET_ADDR,
            "AssetsGuard Vault",
            "mvAST",
            INITIAL_NOW,
        )
        .expect("init");
        fees::set_total_assets(&mut view, U256::from_u64(1_000)).expect("ta");
        share_token::create_shares(&mut view, ALICE_ADDR, U256::from_u64(2_000)).expect("shares");
        // Zero virtual_shares so ceil(1001 * (2000 + 0) / (1000 + 1)) == 2000 == user_shares == total_supply.
        view.put(
            &scalar_key(erc4626::MODULE, "virtual_shares"),
            &U256::ZERO.to_be_bytes(),
        );
        port.mint(VAULT_ADDR, U256::from_u64(2_000)).expect("mint");

        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            U256::from_u64(1_001),
            VM_GAS_BUDGET,
        )
        .expect_err("withdraw exceeding total_assets with sufficient shares must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().muldiv_calls, 1);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Subcase E: Withdraw with `assets > u128::MAX` hits `b_withdraw`'s `exceeds_u128` guard
    //            (matching `erc4626::withdraw`'s `VaultError::CastOverflow`).
    {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut view,
            &port,
            ASSET_ADDR,
            "U128 Withdraw Vault",
            "mvW128",
            INITIAL_NOW,
        )
        .expect("init");
        let u128_max = U256::from_u128(u128::MAX);
        let over_u128 = u128_max.checked_add(U256::ONE).expect("u128::MAX + 1");
        fees::set_total_assets(&mut view, u128_max).expect("ta");
        share_token::create_shares(&mut view, ALICE_ADDR, u128_max).expect("shares");
        port.mint(VAULT_ADDR, over_u128).expect("mint");

        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            over_u128,
            VM_GAS_BUDGET,
        )
        .expect_err("withdraw with assets > u128::MAX must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().muldiv_calls, 1);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }
}

#[test]
fn malformed_entry_inputs_and_malformed_storage_values_trap_and_rollback() {
    let slice = build_lowered_morpho_u256_slice();

    // 1. Malformed entry input lengths (0B, 31B, 33B) across deposit, withdraw, and warmup_view.
    {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = seed_vault_state_u256(&mut view);
        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();

        let bad_inputs: [&[u8]; 3] = [&[], &[0xAB; 31], &[0xCD; 33]];
        for bad in bad_inputs {
            // Deposit with pre-staged asset transfer rollback.
            let asset_snapshot = port.clone();
            port.transfer_from(VAULT_ADDR, ALICE_ADDR, VAULT_ADDR, DEPOSIT_ASSETS)
                .expect("pre-stage transfer_from");
            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            let err = run_vm_u256_entry(
                &slice.bytecode,
                &mut host,
                FN_DEPOSIT_IDX,
                bad,
                VM_GAS_BUDGET,
            )
            .expect_err("malformed deposit input must abort");
            port = asset_snapshot;
            host.finish_vm_failure(err);
            assert_eq!(err, ErrorCode::UserAbort);
            assert_eq!(kv.borrow().muldiv_calls, 0);
            assert_eq!(kv.borrow().entries, snap_entries);
            assert_eq!(port, snap_port);
            assert!(kv.borrow().logs.is_empty());

            // Withdraw and warmup_view.
            for entry_fn in [FN_WITHDRAW_IDX, FN_WARMUP_VIEW_IDX] {
                let mut host =
                    NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
                let err =
                    run_vm_u256_entry(&slice.bytecode, &mut host, entry_fn, bad, VM_GAS_BUDGET)
                        .expect_err("malformed entry input must abort");
                host.finish_vm_failure(err);
                assert_eq!(err, ErrorCode::UserAbort);
                assert_eq!(kv.borrow().muldiv_calls, 0);
                assert_eq!(kv.borrow().entries, snap_entries);
                assert_eq!(port, snap_port);
                assert!(kv.borrow().logs.is_empty());
            }
        }
    }

    // 2. Malformed storage values (0B, 16B, 31B, 33B) across each of the 4 Morpho storage keys.
    let morpho_keys = [
        scalar_key(fees::MODULE, "total_assets"),
        scalar_key(share_token::MODULE, "total_supply"),
        map_key(share_token::MODULE, "balance_of", &ALICE_ADDR),
        scalar_key(erc4626::MODULE, "virtual_shares"),
    ];
    let bad_values: [&[u8]; 4] = [&[], &[0x11; 16], &[0x22; 31], &[0x33; 33]];

    for (key_idx, key) in morpho_keys.iter().enumerate() {
        for bad_val in bad_values {
            let kv = Rc::new(RefCell::new(KvState::default()));
            let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
            let mut port = seed_vault_state_u256(&mut view);
            view.put(key, bad_val);
            let snap_entries = kv.borrow().entries.clone();
            let snap_port = port.clone();

            // Deposit must abort inside h_read_u256 and roll back storage + pre-staged asset transfer.
            let mut dep_host =
                NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            let dep_err = execute_staged_deposit_u256(
                &slice.bytecode,
                &mut dep_host,
                &mut port,
                ALICE_ADDR,
                DEPOSIT_ASSETS,
                VM_GAS_BUDGET,
            )
            .expect_err("malformed storage slot must abort deposit");
            assert_eq!(
                dep_err,
                ErrorCode::UserAbort,
                "key_idx={key_idx} len={}",
                bad_val.len()
            );
            assert_eq!(kv.borrow().muldiv_calls, 0);
            assert_eq!(kv.borrow().entries, snap_entries);
            assert_eq!(port, snap_port);
            assert!(kv.borrow().logs.is_empty());

            // Withdraw must abort inside h_read_u256 and roll back storage + asset port.
            let mut wd_host =
                NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            let wd_err = execute_staged_withdraw_u256(
                &slice.bytecode,
                &mut wd_host,
                &mut port,
                ALICE_ADDR,
                WITHDRAW_ASSETS,
                VM_GAS_BUDGET,
            )
            .expect_err("malformed storage slot must abort withdraw");
            assert_eq!(wd_err, ErrorCode::UserAbort);
            assert_eq!(kv.borrow().muldiv_calls, 0);
            assert_eq!(kv.borrow().entries, snap_entries);
            assert_eq!(port, snap_port);
            assert!(kv.borrow().logs.is_empty());

            // Warmup view must also abort on the corrupted slot.
            let mut view_host =
                NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, true);
            let view_err = run_vm_u256_entry(
                &slice.bytecode,
                &mut view_host,
                FN_WARMUP_VIEW_IDX,
                &[0u8; 32],
                VM_GAS_BUDGET,
            )
            .expect_err("malformed storage slot must abort warmup view");
            assert_eq!(view_err, ErrorCode::UserAbort);
            assert_eq!(kv.borrow().entries, snap_entries);
            assert_eq!(port, snap_port);
        }
    }

    // 3. Oversized storage value exceeding `max_storage_value_bytes` (32 KiB + 1) -> `StorageFault`.
    {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = seed_vault_state_u256(&mut view);
        let limits = ResourceLimits::default_limits();
        let oversized = vec![0xDD; limits.max_storage_value_bytes as usize + 1];
        view.put(&scalar_key(fees::MODULE, "total_assets"), &oversized);
        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();

        let mut dep_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let dep_err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut dep_host,
            &mut port,
            ALICE_ADDR,
            DEPOSIT_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect_err("oversized storage value must trap StorageFault on deposit");
        assert_eq!(dep_err, ErrorCode::StorageFault);
        assert_eq!(kv.borrow().muldiv_calls, 0);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());

        let mut wd_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let wd_err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut wd_host,
            &mut port,
            ALICE_ADDR,
            WITHDRAW_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect_err("oversized storage value must trap StorageFault on withdraw");
        assert_eq!(wd_err, ErrorCode::StorageFault);
        assert_eq!(kv.borrow().muldiv_calls, 0);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }
}

#[test]
fn u256_arithmetic_overflow_underflow_and_withdraw_muldiv_ceil_overflow_rollback() {
    let slice = build_lowered_morpho_u256_slice();

    // 1. Exact ceiling-only `MULDIV256` overflow boundary:
    //    `y = (5 * U256::MAX + 3) / 6`, `a = 6`, `d = 5` (`total_assets = 4`).
    //    - `mul_div_down(6, y, 5) == Ok(U256::MAX)` (deposit MULDIV256 returns status 0,
    //      then `new_total_supply = total_supply + U256::MAX` traps `ErrorCode::Overflow` 207).
    //    - `mul_div_up(6, y, 5) == Err(ArithmeticOverflow)` (withdraw MULDIV256 returns
    //      status 2 -> `ErrorCode::UserAbort` 204).
    {
        let total_shares = u256_from_be_limbs([
            0xD555_5555_5555_5555,
            0x5555_5555_5555_5555,
            0x5555_5555_5555_5555,
            0x5555_5555_5555_5555,
        ]);
        let assets = U256::from_u64(6);
        let denom = U256::from_u64(5);
        assert_eq!(assets.mul_div_down(total_shares, denom), Ok(U256::MAX));
        assert_eq!(
            assets.mul_div_up(total_shares, denom),
            Err(VaultError::ArithmeticOverflow)
        );

        let virt = erc4626::virtual_shares_for_decimals(ASSET_DECIMALS);
        let supply = total_shares.checked_sub(virt).expect("y - virtual_shares");

        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut view,
            &port,
            ASSET_ADDR,
            "CeilOvf Vault",
            "mvCEIL",
            INITIAL_NOW,
        )
        .expect("init");
        fees::set_total_assets(&mut view, U256::from_u64(4)).expect("ta = 4");
        share_token::create_shares(&mut view, ALICE_ADDR, supply).expect("supply");
        port.mint(VAULT_ADDR, U256::from_u64(4)).expect("vault");
        port.mint(ALICE_ADDR, assets).expect("alice");
        port.set_allowance(ALICE_ADDR, VAULT_ADDR, assets);

        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();

        // Deposit: MULDIV256 succeeds (status 0, minted = U256::MAX), then `new_total_supply` overflows.
        let mut dep_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let dep_err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut dep_host,
            &mut port,
            ALICE_ADDR,
            assets,
            VM_GAS_BUDGET,
        )
        .expect_err("deposit new_total_supply 256-bit overflow must trap Overflow");
        assert_eq!(dep_err, ErrorCode::Overflow);
        assert_eq!(kv.borrow().muldiv_calls, 1);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());

        // Withdraw: MULDIV256 ceiling rounds U256::MAX + 1 -> status 2 -> UserAbort.
        let mut wd_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let wd_err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut wd_host,
            &mut port,
            ALICE_ADDR,
            assets,
            VM_GAS_BUDGET,
        )
        .expect_err("withdraw MULDIV256 ceiling overflow (status 2) must abort");
        assert_eq!(wd_err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().muldiv_calls, 2);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // 2. `denom = total_assets + 1` 256-bit add overflow (`total_assets == U256::MAX` in storage):
    //    traps `ErrorCode::Overflow` (207) before `MULDIV256` on both deposit and withdraw.
    {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = seed_vault_state_u256(&mut view);
        view.put(
            &scalar_key(fees::MODULE, "total_assets"),
            &U256::MAX.to_be_bytes(),
        );
        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();

        let mut dep_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let dep_err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut dep_host,
            &mut port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect_err("total_assets + 1 overflow must trap Overflow on deposit");
        assert_eq!(dep_err, ErrorCode::Overflow);
        assert_eq!(kv.borrow().muldiv_calls, 0);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());

        let mut wd_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let wd_err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut wd_host,
            &mut port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect_err("total_assets + 1 overflow must trap Overflow on withdraw");
        assert_eq!(wd_err, ErrorCode::Overflow);
        assert_eq!(kv.borrow().muldiv_calls, 0);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // 3. `new_user_shares = user_shares + minted_shares` 256-bit add overflow
    //    (when `total_supply + minted_shares` fits, isolating the user-balance add site).
    {
        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
        let mut port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut view,
            &port,
            ASSET_ADDR,
            "UserBalOvf Vault",
            "mvUBAL",
            INITIAL_NOW,
        )
        .expect("init");
        // total_assets = 0, total_supply = 0, user_shares = U256::MAX => deposit 1 mints 1e12 shares,
        // total_supply + 1e12 fits, then user_shares + 1e12 traps ErrorCode::Overflow.
        view.put(
            &map_key(share_token::MODULE, "balance_of", &ALICE_ADDR),
            &U256::MAX.to_be_bytes(),
        );
        port.mint(ALICE_ADDR, U256::ONE).expect("mint");
        port.set_allowance(ALICE_ADDR, VAULT_ADDR, U256::ONE);

        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect_err("new_user_shares overflow must trap Overflow");
        assert_eq!(err, ErrorCode::Overflow);
        assert_eq!(kv.borrow().muldiv_calls, 1);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // 4. Direct `h_u256_sub_checked` underflow probe (cross-limb borrow-out -> `UserAbort`)
    //    plus rollback verification of buffered storage write + staged `MemoryAssetPort`.
    {
        let mut body = vec![
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Ne,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(1),
                    Operand::Constant(Ty::Int(IntTy::U32), 64),
                ),
            ),
            Statement::Cond(
                Operand::Copy(2),
                vec![Statement::Abort(AbortKind::UserAbort)],
                Vec::new(),
            ),
            raw_ptr_from_u32_stmt(3, 0),
            Statement::WithStorage(
                4,
                Ty::Term(0),
                vec![Statement::WithStorage(
                    5,
                    Ty::Term(1),
                    vec![
                        Statement::Assign(6, Rvalue::AddressOf(place_field(3, 0, 0))),
                        Statement::Assign(7, Rvalue::AddressOf(place_field(3, 0, 1))),
                        Statement::Assign(8, Rvalue::AddressOf(place_field(4, 0, 0))),
                        Statement::Assign(9, Rvalue::AddressOf(place_field(4, 0, 1))),
                        Statement::Call(
                            10,
                            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                            vec![Operand::Copy(6), Operand::Copy(8)],
                        ),
                        Statement::Call(
                            10,
                            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                            vec![Operand::Copy(7), Operand::Copy(9)],
                        ),
                        // Buffer a storage write first so underflow proves host rollback.
                        Statement::Assign(11, Rvalue::StaticPointer(ID_STATIC_KEY_ASSETS)),
                        Statement::Call(
                            10,
                            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
                            vec![
                                Operand::Copy(11),
                                Operand::Constant(Ty::Int(IntTy::U32), 4),
                                Operand::Copy(8),
                            ],
                        ),
                        Statement::Call(
                            10,
                            FunctionRef::Function(ID_FN_U256_SUB_CHECKED, Vec::new()),
                            vec![Operand::Copy(8), Operand::Copy(9), Operand::Copy(5)],
                        ),
                        Statement::Call(
                            10,
                            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                            vec![Operand::Copy(5), Operand::Copy(3)],
                        ),
                    ],
                )],
            ),
        ];
        body.extend(pack_fixed_descriptor_stmts(0, 32, 12, 13));

        let entry_fn = Function {
            id: 1,
            name: "a_sub_probe".to_string(),
            generics: Generics {
                parameter_count: 0,
                terms: vec![
                    Term::Named(ID_TYPE_EVENT_PAIR_U256, Vec::new()),
                    Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
                ],
            },
            parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
            result: Ty::Int(IntTy::U64),
            variables: vec![
                Ty::Bool,            // 2: bad_len
                Ty::RawPointer,      // 3: input_ref
                Ty::RawPointer,      // 4: native pair
                Ty::RawPointer,      // 5: native out
                Ty::RawPointer,      // 6: raw_a
                Ty::RawPointer,      // 7: raw_b
                Ty::RawPointer,      // 8: nat_a
                Ty::RawPointer,      // 9: nat_b
                Ty::Unit,            // 10: unit_tmp
                Ty::RawPointer,      // 11: key_ptr
                Ty::Int(IntTy::U64), // 12: ptr64
                Ty::Int(IntTy::U64), // 13: descriptor
            ],
            entry: Entry::Start,
            body,
        };
        let (ty_k, st_k) =
            bytes_static_decls(ID_TYPE_KEY_ASSETS, ID_STATIC_KEY_ASSETS, "k_sub", b"sub!");
        let mut decls = shared_u256_type_decls();
        decls.extend([ty_k, st_k]);
        let program = MirProgram {
            functions: vec![
                entry_fn,
                build_u256_sub_checked_helper(),
                build_swap_u256_helper(),
                build_write_u256_helper(),
            ],
            declarations: decls,
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        let bytecode = lower(&program).expect("sub probe lowers").encode();
        vm_interp::validate_bytecode(&bytecode).expect("valid sub probe rvm");

        let pack_64 = |a: U256, b: U256| -> [u8; 64] {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(&a.to_be_bytes());
            buf[32..64].copy_from_slice(&b.to_be_bytes());
            buf
        };

        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut port = MemoryAssetPort::new(ASSET_DECIMALS);
        port.mint(ALICE_ADDR, U256::from_u64(50)).expect("mint");
        port.set_allowance(ALICE_ADDR, VAULT_ADDR, U256::from_u64(50));

        // Valid cross-limb borrow: [1, 0, 0, 0] - [0, 0, 0, 1] == [0, MAX, MAX, MAX].
        {
            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), [0x55; 32], false);
            let (diff, _, _) = run_vm_u256_entry(
                &bytecode,
                &mut host,
                0,
                &pack_64(
                    u256_from_be_limbs([1, 0, 0, 0]),
                    u256_from_be_limbs([0, 0, 0, 1]),
                ),
                VM_GAS_BUDGET,
            )
            .expect("cross-limb borrow succeeds");
            assert_eq!(diff, u256_from_be_limbs([0, u64::MAX, u64::MAX, u64::MAX]));
            host.finish_vm_failure(ErrorCode::UserAbort); // discard probe write
        }

        // Underflow vectors (LSW borrow-out, cross-limb borrow-out, MSW underflow).
        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();
        for (a, b) in [
            (
                u256_from_be_limbs([0, 0, 0, 0]),
                u256_from_be_limbs([0, 0, 0, 1]),
            ),
            (
                u256_from_be_limbs([0, 1, 0, 0]),
                u256_from_be_limbs([0, 1, 0, 1]),
            ),
            (
                u256_from_be_limbs([0, u64::MAX, u64::MAX, u64::MAX]),
                u256_from_be_limbs([1, 0, 0, 0]),
            ),
        ] {
            let asset_snapshot = port.clone();
            port.transfer_from(VAULT_ADDR, ALICE_ADDR, VAULT_ADDR, U256::from_u64(10))
                .expect("stage transfer");
            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), [0x55; 32], false);
            let err = run_vm_u256_entry(&bytecode, &mut host, 0, &pack_64(a, b), VM_GAS_BUDGET)
                .expect_err("u256 sub underflow must abort");
            port = asset_snapshot;
            host.finish_vm_failure(err);
            assert_eq!(err, ErrorCode::UserAbort);
            assert_eq!(kv.borrow().entries, snap_entries);
            assert_eq!(port, snap_port);
        }
    }

    // 5. `MULDIV256` status 1 (division by zero) after buffering a `STORAGE_WRITE`
    //    and pre-staging `MemoryAssetPort::transfer_from` -> aborts `UserAbort`
    //    and rolls back both buffered VM storage and `MemoryAssetPort`.
    {
        let mut body = vec![
            Statement::Assign(
                2,
                Rvalue::Binary(
                    BinaryOp::Ne,
                    Ty::Int(IntTy::U32),
                    Operand::Copy(1),
                    Operand::Constant(Ty::Int(IntTy::U32), 96),
                ),
            ),
            Statement::Cond(
                Operand::Copy(2),
                vec![Statement::Abort(AbortKind::UserAbort)],
                Vec::new(),
            ),
            raw_ptr_from_u32_stmt(3, 0),
            Statement::WithStorage(
                4,
                Ty::Term(0),
                vec![Statement::WithStorage(
                    5,
                    Ty::Term(1),
                    vec![
                        Statement::Assign(6, Rvalue::AddressOf(place_field(3, 0, 0))),
                        Statement::Assign(7, Rvalue::AddressOf(place_field(3, 0, 1))),
                        Statement::Assign(8, Rvalue::AddressOf(place_field(3, 0, 2))),
                        Statement::Assign(9, Rvalue::AddressOf(place_field(4, 0, 0))),
                        Statement::Assign(10, Rvalue::AddressOf(place_field(4, 0, 1))),
                        Statement::Assign(11, Rvalue::AddressOf(place_field(4, 0, 2))),
                        Statement::Call(
                            12,
                            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                            vec![Operand::Copy(6), Operand::Copy(9)],
                        ),
                        Statement::Call(
                            12,
                            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                            vec![Operand::Copy(7), Operand::Copy(10)],
                        ),
                        Statement::Call(
                            12,
                            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                            vec![Operand::Copy(8), Operand::Copy(11)],
                        ),
                        // Buffer a storage write before hitting MULDIV256 div-by-zero.
                        Statement::Assign(13, Rvalue::StaticPointer(ID_STATIC_KEY_ASSETS)),
                        Statement::Call(
                            12,
                            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
                            vec![
                                Operand::Copy(13),
                                Operand::Constant(Ty::Int(IntTy::U32), 4),
                                Operand::Copy(9),
                            ],
                        ),
                        Statement::Call(
                            12,
                            FunctionRef::Function(ID_FN_MULDIV256, Vec::new()),
                            vec![
                                Operand::Copy(9),
                                Operand::Copy(10),
                                Operand::Copy(11),
                                Operand::Copy(5),
                                Operand::Constant(Ty::Int(IntTy::U32), 0),
                            ],
                        ),
                        Statement::Call(
                            12,
                            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                            vec![Operand::Copy(5), Operand::Copy(3)],
                        ),
                    ],
                )],
            ),
        ];
        body.extend(pack_fixed_descriptor_stmts(0, 32, 14, 15));

        let entry_fn = Function {
            id: 1,
            name: "a_muldiv_div0_rollback".to_string(),
            generics: Generics {
                parameter_count: 0,
                terms: vec![
                    Term::Named(ID_TYPE_MULDIV_INPUT, Vec::new()),
                    Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
                ],
            },
            parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
            result: Ty::Int(IntTy::U64),
            variables: vec![
                Ty::Bool,            // 2: bad_len
                Ty::RawPointer,      // 3: input_ref
                Ty::RawPointer,      // 4: ws_in
                Ty::RawPointer,      // 5: ws_out
                Ty::RawPointer,      // 6: raw_a
                Ty::RawPointer,      // 7: raw_y
                Ty::RawPointer,      // 8: raw_d
                Ty::RawPointer,      // 9: nat_a
                Ty::RawPointer,      // 10: nat_y
                Ty::RawPointer,      // 11: nat_d
                Ty::Unit,            // 12: unit_tmp
                Ty::RawPointer,      // 13: key_ptr
                Ty::Int(IntTy::U64), // 14: ptr64
                Ty::Int(IntTy::U64), // 15: descriptor
            ],
            entry: Entry::Start,
            body,
        };
        let (ty_k, st_k) =
            bytes_static_decls(ID_TYPE_KEY_ASSETS, ID_STATIC_KEY_ASSETS, "k_div0", b"div0");
        let mut decls = shared_u256_type_decls();
        decls.extend([ty_k, st_k]);
        let program = MirProgram {
            functions: vec![
                entry_fn,
                build_muldiv256_helper(),
                build_swap_u256_helper(),
                build_write_u256_helper(),
            ],
            declarations: decls,
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        let bytecode = lower(&program)
            .expect("div0 rollback probe lowers")
            .encode();
        vm_interp::validate_bytecode(&bytecode).expect("valid div0 rollback probe rvm");

        let mut buf = [0u8; 96];
        buf[0..32].copy_from_slice(&U256::from_u64(42).to_be_bytes());
        buf[32..64].copy_from_slice(&U256::from_u64(99).to_be_bytes());
        buf[64..96].copy_from_slice(&U256::ZERO.to_be_bytes());

        let kv = Rc::new(RefCell::new(KvState::default()));
        let mut port = MemoryAssetPort::new(ASSET_DECIMALS);
        port.mint(ALICE_ADDR, U256::from_u64(100)).expect("mint");
        port.set_allowance(ALICE_ADDR, VAULT_ADDR, U256::from_u64(100));
        let snap_entries = kv.borrow().entries.clone();
        let snap_port = port.clone();

        let asset_snapshot = port.clone();
        port.transfer_from(VAULT_ADDR, ALICE_ADDR, VAULT_ADDR, U256::from_u64(42))
            .expect("stage transfer");
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), [0x66; 32], false);
        let err = run_vm_u256_entry(&bytecode, &mut host, 0, &buf, VM_GAS_BUDGET)
            .expect_err("MULDIV256 status 1 div-by-zero must abort");
        port = asset_snapshot;
        host.finish_vm_failure(err);
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().muldiv_calls, 1);
        assert_eq!(kv.borrow().entries, snap_entries);
        assert_eq!(port, snap_port);
        assert!(kv.borrow().logs.is_empty());
    }
}

#[test]
fn late_tight_gas_oog_and_withdraw_storage_commit_failure_rollback() {
    let slice = build_lowered_morpho_u256_slice();

    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut port = seed_vault_state_u256(&mut view);
    let initial_entries = kv.borrow().entries.clone();
    let initial_port = port.clone();

    // 1. Load-time OOG (`budget = 1`) on deposit before step 0 -> rolls back pre-staged transfer/allowance.
    {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            DEPOSIT_ASSETS,
            1,
        )
        .expect_err("load-time OOG must trap OutOfGas");
        assert_eq!(err, ErrorCode::OutOfGas);
        assert_eq!(kv.borrow().muldiv_calls, 0);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // 2. Late-stage tight-gas OOG on deposit (`PINNED_DEPOSIT_COLD_GAS - 1`):
    //    executes MULDIV256, buffers all 3 STORAGE_WRITEs and EMIT_LOG, then traps OutOfGas
    //    before RETURN -> buffered writes/logs are discarded and asset port rolls back.
    {
        let calls_before = kv.borrow().muldiv_calls;
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            DEPOSIT_ASSETS,
            PINNED_DEPOSIT_COLD_GAS - 1,
        )
        .expect_err("exact -1 tight-gas deposit must trap OutOfGas");
        assert_eq!(err, ErrorCode::OutOfGas);
        assert_eq!(kv.borrow().muldiv_calls, calls_before + 1);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // 3. Late-stage tight-gas OOG on withdraw (`PINNED_WITHDRAW_COLD_GAS - 1`):
    //    executes MULDIV256, guards, and buffered STORAGE_WRITEs/EMIT_LOG, then traps OutOfGas.
    {
        let calls_before = kv.borrow().muldiv_calls;
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            WITHDRAW_ASSETS,
            PINNED_WITHDRAW_COLD_GAS - 1,
        )
        .expect_err("exact -1 tight-gas withdraw must trap OutOfGas");
        assert_eq!(err, ErrorCode::OutOfGas);
        assert_eq!(kv.borrow().muldiv_calls, calls_before + 1);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // 4. Storage commit failure on withdraw (`fail_storage_writes = true`):
    //    VM succeeds, `asset_port.transfer` runs, then `commit_storage_changes` returns
    //    `StorageFault` -> rolls back BOTH VM storage AND the `MemoryAssetPort` transfer.
    {
        let calls_before = kv.borrow().muldiv_calls;
        kv.borrow_mut().fail_storage_writes = true;
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            WITHDRAW_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect_err("storage commit failure on withdraw must roll back transfer and storage");
        kv.borrow_mut().fail_storage_writes = false;
        assert_eq!(err, ErrorCode::StorageFault);
        assert_eq!(kv.borrow().muldiv_calls, calls_before + 1);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // 5. Runtime per-program storage-stake limit (`covered_bytes = 0`):
    //    both deposit and withdraw trap `StorageFault` (601) at `STORAGE_WRITE`
    //    and roll back VM storage + `MemoryAssetPort` + logs.
    {
        let calls_before = kv.borrow().muldiv_calls;
        let mut dep_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        dep_host.set_storage_stake(ProgramStakeRecordV1 {
            covered_bytes: 0,
            used_bytes: 0,
        });
        let dep_err = execute_staged_deposit_u256(
            &slice.bytecode,
            &mut dep_host,
            &mut port,
            ALICE_ADDR,
            DEPOSIT_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect_err("zero storage stake must trap StorageFault on deposit");
        assert_eq!(dep_err, ErrorCode::StorageFault);
        assert_eq!(kv.borrow().muldiv_calls, calls_before + 1);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());

        let mut wd_host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        wd_host.set_storage_stake(ProgramStakeRecordV1 {
            covered_bytes: 0,
            used_bytes: 0,
        });
        let wd_err = execute_staged_withdraw_u256(
            &slice.bytecode,
            &mut wd_host,
            &mut port,
            ALICE_ADDR,
            WITHDRAW_ASSETS,
            VM_GAS_BUDGET,
        )
        .expect_err("zero storage stake must trap StorageFault on withdraw");
        assert_eq!(wd_err, ErrorCode::StorageFault);
        assert_eq!(kv.borrow().muldiv_calls, calls_before + 2);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }
}

#[test]
fn hostile_entry_abi_selector_view_mode_and_output_capacity_bypass_attempts() {
    let slice = build_lowered_morpho_u256_slice();

    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut port = seed_vault_state_u256(&mut view);
    let initial_entries = kv.borrow().entries.clone();
    let initial_port = port.clone();

    // 1. Export selector / view-flag enforcement (`resolve_export_selector`):
    //    mutating selectors cannot be dispatched in view mode, view selector cannot be
    //    dispatched in call mode, and unknown/internal selectors are rejected.
    {
        let validated =
            vm_interp::validate_bytecode(&slice.bytecode).expect("validated exports table");
        let exports = validated.exports();
        assert_eq!(
            resolve_export_selector(exports, SEL_DEPOSIT, false)
                .expect("deposit call")
                .func_idx,
            FN_DEPOSIT_IDX
        );
        assert_eq!(
            resolve_export_selector(exports, SEL_WITHDRAW, false)
                .expect("withdraw call")
                .func_idx,
            FN_WITHDRAW_IDX
        );
        assert_eq!(
            resolve_export_selector(exports, SEL_WARMUP_VIEW, true)
                .expect("warmup view")
                .func_idx,
            FN_WARMUP_VIEW_IDX
        );
        assert_eq!(
            resolve_export_selector(exports, SEL_DEPOSIT, true),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_export_selector(exports, SEL_WITHDRAW, true),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_export_selector(exports, SEL_WARMUP_VIEW, false),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_export_selector(exports, 0xDEAD, false),
            Err(HostCode::BadSelector)
        );
        assert_eq!(
            resolve_export_selector(exports, 3, false),
            Err(HostCode::BadSelector)
        );
    }

    // 2. Direct view-mode and static-mode bypass attempts on mutating entries:
    //    even if a caller bypasses selector filtering, `NearHost` rejects `STORAGE_WRITE`
    //    with `ErrorCode::ReadOnlyMode` (503) and rolls back storage + `MemoryAssetPort`.
    {
        for use_static_mode in [false, true] {
            let calls_before = kv.borrow().muldiv_calls;
            let mut dep_host = NearHost::new(
                TestNearBackend::new(kv.clone()),
                slice.program_id,
                !use_static_mode,
            );
            if use_static_mode {
                dep_host.set_static_mode(true);
            }
            let dep_err = execute_staged_deposit_u256(
                &slice.bytecode,
                &mut dep_host,
                &mut port,
                ALICE_ADDR,
                DEPOSIT_ASSETS,
                VM_GAS_BUDGET,
            )
            .expect_err("mutating deposit in view/static mode must trap ReadOnlyMode");
            assert_eq!(dep_err, ErrorCode::ReadOnlyMode);
            assert_eq!(kv.borrow().muldiv_calls, calls_before + 1);
            assert_eq!(kv.borrow().entries, initial_entries);
            assert_eq!(port, initial_port);
            assert!(kv.borrow().logs.is_empty());

            let mut wd_host = NearHost::new(
                TestNearBackend::new(kv.clone()),
                slice.program_id,
                !use_static_mode,
            );
            if use_static_mode {
                wd_host.set_static_mode(true);
            }
            let wd_err = execute_staged_withdraw_u256(
                &slice.bytecode,
                &mut wd_host,
                &mut port,
                ALICE_ADDR,
                WITHDRAW_ASSETS,
                VM_GAS_BUDGET,
            )
            .expect_err("mutating withdraw in view/static mode must trap ReadOnlyMode");
            assert_eq!(wd_err, ErrorCode::ReadOnlyMode);
            assert_eq!(kv.borrow().muldiv_calls, calls_before + 2);
            assert_eq!(kv.borrow().entries, initial_entries);
            assert_eq!(port, initial_port);
            assert!(kv.borrow().logs.is_empty());
        }
    }

    // 3. Direct entry-ABI bypass attempts via `Interpreter::new_with_entry`:
    //    - Out-of-range function index -> `BadFunctionTable`
    //    - Internal helper with `param_count != 2` (e.g. `h_muldiv256`, `h_read_u256`) -> `InvalidOperand`
    //    - Oversized raw entry input (`MAX_CALL_ARGS_BYTES_V1 + 1`) -> `InvalidOperand`
    {
        let err_oob_fn = Interpreter::new_with_entry(
            &slice.bytecode,
            DEFAULT_MEMORY_SIZE_BYTES_V1,
            VM_GAS_BUDGET,
            99,
            &[0u8; 32],
        )
        .err()
        .expect("out-of-range entry_fn must fail")
        .code();
        assert_eq!(err_oob_fn, ErrorCode::BadFunctionTable);

        for helper_fn_idx in [3u32, 4u32] {
            let err_arity = Interpreter::new_with_entry(
                &slice.bytecode,
                DEFAULT_MEMORY_SIZE_BYTES_V1,
                VM_GAS_BUDGET,
                helper_fn_idx,
                &[0u8; 32],
            )
            .err()
            .expect("internal helper with non-2 arity must fail entry ABI")
            .code();
            assert_eq!(err_arity, ErrorCode::InvalidOperand);
        }

        let oversized_args = vec![0u8; MAX_CALL_ARGS_BYTES_V1 as usize + 1];
        let err_oversized = Interpreter::new_with_entry(
            &slice.bytecode,
            DEFAULT_MEMORY_SIZE_BYTES_V1,
            VM_GAS_BUDGET,
            FN_DEPOSIT_IDX,
            &oversized_args,
        )
        .err()
        .expect("oversized entry input must fail")
        .code();
        assert_eq!(err_oversized, ErrorCode::InvalidOperand);

        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
    }

    // 4. Hostile forged return descriptors exceeding output capacity or guest bounds:
    //    a lowered MIR entry writes to storage and emits a log, then returns a forged
    //    `(ptr | (len << 32))` descriptor; `copy_return_bytes_from_guest` rejects every
    //    hostile descriptor and the host rolls back buffered storage, logs, and `MemoryAssetPort`.
    {
        let forged_pair_decl = Declaration {
            id: 300,
            name: "ForgedDescInput".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: Generics {
                    parameter_count: 0,
                    terms: Vec::new(),
                },
                variants: vec![vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)]],
                repr: Repr::default(),
                hides_niche: false,
            }),
        };
        let (ty_k, st_k) = bytes_static_decls(
            ID_TYPE_KEY_ASSETS,
            ID_STATIC_KEY_ASSETS,
            "k_forged",
            b"frg!",
        );
        let forged_fn = Function {
            id: 1,
            name: "a_forged_return".to_string(),
            generics: Generics {
                parameter_count: 0,
                terms: vec![Term::Named(300, Vec::new())],
            },
            parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
            result: Ty::Int(IntTy::U64),
            variables: vec![
                Ty::RawPointer,      // 2: input_ref
                Ty::RawPointer,      // 3: key_ptr
                Ty::Int(IntTy::U64), // 4: syscall res
                Ty::Int(IntTy::U32), // 5: forged_ptr
                Ty::Int(IntTy::U32), // 6: forged_len
                Ty::Int(IntTy::U64), // 7: ptr64
                Ty::Int(IntTy::U64), // 8: len64
                Ty::Int(IntTy::U64), // 9: len_shifted
                Ty::Int(IntTy::U64), // 10: descriptor
            ],
            entry: Entry::Start,
            body: vec![
                raw_ptr_from_u32_stmt(2, 0),
                Statement::Assign(3, Rvalue::StaticPointer(ID_STATIC_KEY_ASSETS)),
                // Buffer a storage write and a log before returning the forged descriptor.
                Statement::Assign(
                    4,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"rattle_storage_write".to_vec()),
                        vec![
                            Operand::Copy(3),
                            Operand::Constant(Ty::Int(IntTy::U32), 4),
                            Operand::Copy(2),
                            Operand::Constant(Ty::Int(IntTy::U32), 8),
                        ],
                    ),
                ),
                Statement::Assign(
                    4,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"report".to_vec()),
                        vec![Operand::Copy(2), Operand::Constant(Ty::Int(IntTy::U32), 8)],
                    ),
                ),
                Statement::Assign(5, Rvalue::Load(place_field(2, 0, 0))),
                Statement::Assign(6, Rvalue::Load(place_field(2, 0, 1))),
                Statement::Assign(
                    7,
                    Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(5)),
                ),
                Statement::Assign(
                    8,
                    Rvalue::Cast(Ty::Int(IntTy::U32), Ty::Int(IntTy::U64), Operand::Copy(6)),
                ),
                Statement::Assign(
                    9,
                    Rvalue::Binary(
                        BinaryOp::Shl(Mode::Wrapping),
                        Ty::Int(IntTy::U64),
                        Operand::Copy(8),
                        Operand::Constant(Ty::Int(IntTy::U64), 32),
                    ),
                ),
                Statement::Assign(
                    10,
                    Rvalue::Binary(
                        BinaryOp::BitOr,
                        Ty::Int(IntTy::U64),
                        Operand::Copy(7),
                        Operand::Copy(9),
                    ),
                ),
                Statement::Return(Operand::Copy(10)),
            ],
        };
        let forged_program = MirProgram {
            functions: vec![forged_fn],
            declarations: vec![forged_pair_decl, ty_k, st_k],
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        let forged_bytecode = lower(&forged_program)
            .expect("forged probe lowers")
            .encode();
        vm_interp::validate_bytecode(&forged_bytecode).expect("valid forged probe rvm");

        let probe_layout = Interpreter::new_with_entry(
            &forged_bytecode,
            DEFAULT_MEMORY_SIZE_BYTES_V1,
            VM_GAS_BUDGET,
            0,
            &[0u8; 8],
        )
        .expect("probe forged layout")
        .state
        .layout;

        let forged_cases: [(u32, u32, ReturnCopyError); 5] = [
            // Exceeds MAX_RETURN_BYTES_V1 -> HostCode::ReturnTooLarge (708)
            (
                probe_layout.heap_base,
                MAX_RETURN_BYTES_V1 as u32 + 1,
                ReturnCopyError::Host(HostCode::ReturnTooLarge),
            ),
            // Null page [0, 65536) -> ErrorCode::OutOfRegion (300)
            (0, 32, ReturnCopyError::Vm(ErrorCode::OutOfRegion)),
            // Address-space overflow -> ErrorCode::BadAddress (302)
            (0xFFFF_FFF0, 32, ReturnCopyError::Vm(ErrorCode::BadAddress)),
            // Straddling Heap -> StorageStack region boundary -> ErrorCode::OutOfBounds (303)
            (
                probe_layout.heap_limit - 16,
                32,
                ReturnCopyError::Vm(ErrorCode::OutOfBounds),
            ),
            // Attempting to exfiltrate VM-internal Stack frame -> ErrorCode::AccessViolation (304)
            (
                probe_layout.stack_base,
                32,
                ReturnCopyError::Vm(ErrorCode::AccessViolation),
            ),
        ];

        for (forged_ptr, forged_len, expected_err) in forged_cases {
            let mut input = [0u8; 8];
            input[0..4].copy_from_slice(&forged_ptr.to_le_bytes());
            input[4..8].copy_from_slice(&forged_len.to_le_bytes());

            let asset_snapshot = port.clone();
            port.transfer_from(VAULT_ADDR, ALICE_ADDR, VAULT_ADDR, DEPOSIT_ASSETS)
                .expect("pre-stage transfer_from");

            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            let mut interp = Interpreter::new_with_entry(
                &forged_bytecode,
                DEFAULT_MEMORY_SIZE_BYTES_V1,
                VM_GAS_BUDGET,
                0,
                &input,
            )
            .expect("load forged return probe");
            let ExitReason::Return(descriptor) = interp
                .run(&mut host, u64::MAX)
                .expect("forged probe returns descriptor");
            let copy_err = copy_return_bytes_from_guest(descriptor, &interp.memory)
                .expect_err("hostile return descriptor must be rejected");
            assert_eq!(copy_err, expected_err);

            port = asset_snapshot;
            match copy_err {
                ReturnCopyError::Host(code) => {
                    host.finish_host_failure(code);
                }
                ReturnCopyError::Vm(code) => {
                    host.finish_vm_failure(code);
                }
            }
            assert_eq!(kv.borrow().entries, initial_entries);
            assert_eq!(port, initial_port);
            assert!(kv.borrow().logs.is_empty());
        }
    }

    // 5. Hostile `MULDIV256` syscall output-capacity & argument bypass attempts via
    //    `build_raw_muldiv256_trampoline`:
    //    - `out_ptr = 0` (Null page) -> `BadSyscallArgument`
    //    - `out_ptr = ReadOnly static` (unwritable region) -> `BadSyscallArgument`
    //    - `round_up = 2` (invalid rounding mode) -> `BadSyscallArgument`
    //    - `in_len = 95` (wrong input length) -> `BadSyscallArgument`
    {
        let probe_cfg_decl = Declaration {
            id: 301,
            name: "MulDivHostileCfg".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: Generics {
                    parameter_count: 0,
                    terms: Vec::new(),
                },
                variants: vec![vec![
                    Ty::Int(IntTy::U32), // in_len
                    Ty::Int(IntTy::U32), // out_mode: 0=null, 1=readonly, 2=valid heap
                    Ty::Int(IntTy::U32), // round_up
                ]],
                repr: Repr::default(),
                hides_niche: false,
            }),
        };
        let (ty_ro, st_ro) = bytes_static_decls(
            ID_TYPE_KEY_ASSETS,
            ID_STATIC_KEY_ASSETS,
            "ro_muldiv_out",
            &[0xAA; 32],
        );
        let probe_fn = Function {
            id: 1,
            name: "a_muldiv_hostile".to_string(),
            generics: Generics {
                parameter_count: 0,
                terms: vec![
                    Term::Named(301, Vec::new()),
                    Term::Named(ID_TYPE_MULDIV_INPUT, Vec::new()),
                    Term::Named(ID_TYPE_U256_SLOT, Vec::new()),
                ],
            },
            parameters: vec![Ty::Int(IntTy::U32), Ty::Int(IntTy::U32)],
            result: Ty::Int(IntTy::U64),
            variables: vec![
                Ty::RawPointer,      // 2: input_ref
                Ty::Int(IntTy::U32), // 3: in_len
                Ty::Int(IntTy::U32), // 4: out_mode
                Ty::Int(IntTy::U32), // 5: round_up
                Ty::RawPointer,      // 6: in_buf (96B valid StorageStack)
                Ty::RawPointer,      // 7: valid_out (32B valid StorageStack)
                Ty::RawPointer,      // 8: chosen_out
                Ty::Bool,            // 9: cmp
                Ty::Int(IntTy::U64), // 10: status
            ],
            entry: Entry::Start,
            body: vec![
                raw_ptr_from_u32_stmt(2, 0),
                Statement::Assign(3, Rvalue::Load(place_field(2, 0, 0))),
                Statement::Assign(4, Rvalue::Load(place_field(2, 0, 1))),
                Statement::Assign(5, Rvalue::Load(place_field(2, 0, 2))),
                Statement::WithStorage(
                    6,
                    Ty::Term(1),
                    vec![Statement::WithStorage(
                        7,
                        Ty::Term(2),
                        vec![
                            Statement::Assign(8, Rvalue::Operand(Operand::Copy(7))),
                            Statement::Assign(
                                9,
                                Rvalue::Binary(
                                    BinaryOp::Eq,
                                    Ty::Int(IntTy::U32),
                                    Operand::Copy(4),
                                    Operand::Constant(Ty::Int(IntTy::U32), 0),
                                ),
                            ),
                            Statement::Cond(
                                Operand::Copy(9),
                                vec![Statement::Assign(
                                    8,
                                    Rvalue::Operand(Operand::Constant(Ty::RawPointer, 0)),
                                )],
                                Vec::new(),
                            ),
                            Statement::Assign(
                                9,
                                Rvalue::Binary(
                                    BinaryOp::Eq,
                                    Ty::Int(IntTy::U32),
                                    Operand::Copy(4),
                                    Operand::Constant(Ty::Int(IntTy::U32), 1),
                                ),
                            ),
                            Statement::Cond(
                                Operand::Copy(9),
                                vec![Statement::Assign(
                                    8,
                                    Rvalue::StaticPointer(ID_STATIC_KEY_ASSETS),
                                )],
                                Vec::new(),
                            ),
                            Statement::Call(
                                10,
                                FunctionRef::Function(ID_FN_RAW_MULDIV256, Vec::new()),
                                vec![
                                    Operand::Copy(6),
                                    Operand::Copy(3),
                                    Operand::Copy(8),
                                    Operand::Copy(5),
                                ],
                            ),
                        ],
                    )],
                ),
                Statement::Return(Operand::Copy(10)),
            ],
        };
        let mut decls = shared_u256_type_decls();
        decls.extend([probe_cfg_decl, ty_ro, st_ro]);
        let probe_program = MirProgram {
            functions: vec![probe_fn, build_raw_muldiv256_trampoline()],
            declarations: decls,
            roots: vec![1],
            target: TargetProfile::RATTLE_VM_V1,
        };
        let probe_bytecode = lower(&probe_program)
            .expect("muldiv hostile probe lowers")
            .encode();
        vm_interp::validate_bytecode(&probe_bytecode).expect("valid muldiv hostile probe rvm");

        for (in_len, out_mode, round_up) in [
            (96u32, 0u32, 0u32), // Null out_ptr
            (96u32, 1u32, 0u32), // ReadOnly out_ptr
            (96u32, 2u32, 2u32), // Invalid round_up
            (95u32, 2u32, 0u32), // Wrong in_len
        ] {
            let mut input = [0u8; 12];
            input[0..4].copy_from_slice(&in_len.to_le_bytes());
            input[4..8].copy_from_slice(&out_mode.to_le_bytes());
            input[8..12].copy_from_slice(&round_up.to_le_bytes());

            let calls_before = kv.borrow().muldiv_calls;
            let asset_snapshot = port.clone();
            port.transfer_from(VAULT_ADDR, ALICE_ADDR, VAULT_ADDR, DEPOSIT_ASSETS)
                .expect("pre-stage transfer_from");

            let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
            let err = run_vm_u256_entry(&probe_bytecode, &mut host, 0, &input, VM_GAS_BUDGET)
                .expect_err("hostile MULDIV256 argument/output capacity must trap");
            port = asset_snapshot;
            host.finish_vm_failure(err);
            assert_eq!(err, ErrorCode::BadSyscallArgument);
            assert_eq!(kv.borrow().muldiv_calls, calls_before);
            assert_eq!(kv.borrow().entries, initial_entries);
            assert_eq!(port, initial_port);
            assert!(kv.borrow().logs.is_empty());
        }
    }
}

#[path = "support/morpho_install.rs"]
mod morpho_install;

pub(crate) fn fixture() -> (Vec<u8>, usize) {
    (build_lowered_morpho_u256_slice().bytecode, 3)
}

#[test]
fn independent_state_install_and_reload() {
    let (code, exports) = fixture();
    let manifest = morpho_install::manifest_for(&code, exports)
        .encode()
        .unwrap();
    morpho_install::round_trip(&code, &manifest, exports);
}
