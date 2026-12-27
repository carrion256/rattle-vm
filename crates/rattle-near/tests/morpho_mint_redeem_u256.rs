//! Full-width `U256` lowered MIR/`.rvm` Morpho Vault V2 `mint`/`redeem`
//! integration test using the `MULDIV256` precompile syscall (ID 11).
//!
//! # What this test exercises
//!
//! - Constructs a deterministic MIR program (`rattle_mir_lower::mir`) covering
//!   full 256-bit `U256` ERC-4626 `mint` and `redeem` accounting over the exact
//!   `rattle-morpho-v2` storage keys and 32-byte big-endian `U256` value layout:
//!   - `fees::total_assets` (`scalar_key("fees", "total_assets")`)
//!   - `share_token::total_supply` (`scalar_key("share_token", "total_supply")`)
//!   - `share_token::balance_of` (`map_key("share_token", "balance_of", &ALICE_ADDR)`)
//!   - `erc4626::virtual_shares` (`scalar_key("erc4626", "virtual_shares")`)
//! - Implements 4-limb (64-bit x 4) checked `U256` addition (carry propagation +
//!   `ErrorCode::Overflow` 207 trap on 256-bit overflow), 4-limb checked
//!   subtraction (borrow propagation + `UserAbort` 204), 4-limb unsigned `<`
//!   comparison, and 32-byte big-endian <-> native 4-limb conversion in MIR.
//! - Uses `MULDIV256` (syscall ID 11) directly via `rattle_muldiv256` for exact
//!   512-bit intermediate math, aborting (`UserAbort` 204) on precompile status
//!   `1` (division by zero) or `2` (quotient overflow):
//!   - `mint`: `ceil(shares * (total_assets + 1) / (total_supply + virtual_shares))`
//!     (`round_up = 1`, matching `erc4626::preview_mint`)
//!   - `redeem`: `floor(shares * (total_assets + 1) / (total_supply + virtual_shares))`
//!     (`round_up = 0`, matching `erc4626::preview_redeem`)
//! - Uses raw-bytes entry (`Interpreter::new_with_entry`) with the canonical v1
//!   external entry signature `(input_ptr: u32, input_len: u32) -> u64`,
//!   passing the full 32-byte big-endian `shares: U256` into guest `Heap`.
//! - Emits a canonical 64-byte big-endian `EMIT_LOG` payload
//!   `[assets_be32 || shares_be32]` (matching ABI-encoded `(uint256 assets,
//!   uint256 shares)` and the deposit/withdraw fixture conventions) via `report`.
//! - Writes the 32-byte big-endian `U256` result (`required_assets` for `mint`,
//!   `withdrawn_assets` for `redeem`, `total_assets` for warmup) into guest
//!   `Heap` at `input_ptr` and returns the canonical v1 return descriptor
//!   `(input_ptr as u64) | (32u64 << 32)`.
//! - Executes through `vm_interp::Interpreter` + `NearHost` + a deterministic
//!   `NearHostBackend` delegating `mul_div_u256` to
//!   `rattle_morpho_v2::u256::U256::{mul_div_down, mul_div_up}` (cross-checked
//!   against `rattle_near::near_host::compute_mul_div_u256`) and connects
//!   `MemoryAssetPort` with atomic rollback on VM trap, asset transfer failure,
//!   or storage commit failure.
//! - Verifies exact post-state, return, log, and asset-port parity against
//!   `rattle_morpho_v2::erc4626::{preview_mint, mint, preview_redeem, redeem}`,
//!   measures and pins cold vs warm VM gas, and covers hostile paths.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition, UnaryOp,
};
use rattle_morpho_v2::erc4626::{self, MintRequestV1, RedeemRequestV1, VaultContextV1};
use rattle_morpho_v2::fees;
use rattle_morpho_v2::gates::AllowAllPredicate;
use rattle_morpho_v2::mock_adapter::{MockAdapterPort, MockAdapterRegistry};
use rattle_morpho_v2::ports::{AssetPort, MemoryAssetPort};
use rattle_morpho_v2::share_token;
use rattle_morpho_v2::storage_codec::{map_key, scalar_key, MemoryStorage, VaultStorage};
use rattle_morpho_v2::types::{Address, VaultError};
use rattle_morpho_v2::u256::U256;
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

const ASSET_ADDR: Address = [0xAA; 20];
const VAULT_ADDR: Address = [0x10; 20];
const ALICE_ADDR: Address = [0x01; 20];
const BOB_ADDR: Address = [0x02; 20];

const ASSET_DECIMALS: u8 = 6; // virtual_shares = 10^(18 - 6) = 1_000_000_000_000 (1e12)
const INITIAL_NOW: u64 = 1_700_000_000;

const VM_GAS_BUDGET: Gas = 4_000_000;

// Exact deterministic `.rvm` size and `gas-v1` measurements for this lowered
// full-width U256 Morpho `mint`/`redeem` slice (10 functions; `h_muldiv256`
// emits `SYSCALL 11` directly via `rattle_muldiv256`).
// Breakdown:
// - `EXPECTED_MULDIV256_SYSCALL_GAS` = 30 (dispatch_base) + 5_000 (base) + 3 * 8 (96B in) = 5_054.
// - `PINNED_COLD_WARM_DELTA_GAS` = sum over the 4 Morpho storage keys (lens [29, 36, 58, 34],
//   words32 [1, 2, 2, 2]) of `storage_read(cold) - storage_read(warm)` with `out_words = 1025`
//   (32B header + 32 KiB max storage value buffer) = 96_812.
// - `PINNED_REDEEM_*_GAS` exceeds `PINNED_MINT_*_GAS` by 855 gas due to the three extra
//   full-width `h_u256_lt` solvency guards and three 4-limb borrow-propagating subtractions.
const PINNED_RVM_BYTES: usize = 11_104;
const PINNED_CODE_BYTES: usize = 6_292;
const EXPECTED_MULDIV256_SYSCALL_GAS: Gas = 30 + 5_000 + 3 * 8; // 5_054
const PINNED_WARMUP_VIEW_GAS: Gas = 176_498;
const PINNED_MINT_COLD_GAS: Gas = 344_584;
const PINNED_MINT_WARM_GAS: Gas = 247_772;
const PINNED_REDEEM_COLD_GAS: Gas = 345_439;
const PINNED_REDEEM_WARM_GAS: Gas = 248_627;
const PINNED_COLD_WARM_DELTA_GAS: Gas = 96_812;

const FN_MINT_IDX: u32 = 0;
const FN_REDEEM_IDX: u32 = 1;
const FN_WARMUP_VIEW_IDX: u32 = 2;

const SEL_MINT: u32 = 0x2004;
const SEL_REDEEM: u32 = 0x2005;
const SEL_WARMUP_VIEW: u32 = 0x2006;

const ID_FN_MINT: u64 = 1;
const ID_FN_REDEEM: u64 = 2;
const ID_FN_WARMUP_VIEW: u64 = 3;
const ID_FN_MULDIV256: u64 = 10;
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
const WS_SHARES: u32 = 0;
const WS_TOTAL_ASSETS: u32 = 1;
const WS_TOTAL_SUPPLY: u32 = 2;
const WS_USER_SHARES: u32 = 3;
const WS_VIRTUAL_SHARES: u32 = 4;
const WS_ONE: u32 = 5;
const WS_TOTAL_SHARES: u32 = 6;
const WS_ASSETS_PLUS_ONE: u32 = 7;
const WS_ASSETS_DELTA: u32 = 8;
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

// Full-width U256 test vectors exceeding u64::MAX (assets) and u128::MAX / 2^192 (shares/supply).
// - `INITIAL_TOTAL_ASSETS` > 2^64, near limb3 wrap so adding minted assets carries limb3 -> limb2.
// - `MINT_SHARES` and `REDEEM_SHARES` have all 4 64-bit limbs non-zero (> 2^192), so both
//   `MINT_SHARES * (total_assets + 1)` and `REDEEM_SHARES * (total_assets + 1)` exceed 2^256
//   (strictly requiring 512-bit `MULDIV256`) and exercise cross-limb carry/borrow propagation.
const INITIAL_TOTAL_ASSETS: U256 = u256_from_be_limbs([0, 0, 5, 0xFFFF_FFFF_FFFF_0000]);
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
const MINT_SHARES: U256 = u256_from_be_limbs([
    0x0000_0000_0000_0003,
    0x0000_0000_0000_0001,
    0x2345_6789_ABCD_EF01,
    0x0000_0000_0000_3456,
]);
const REDEEM_SHARES: U256 = u256_from_be_limbs([
    0x0000_0000_0000_0002,
    0x0000_0000_0000_0001,
    0x4567_89AB_CDEF_0123,
    0x0000_0000_0000_5678,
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
        Statement::Cond(
            Operand::Copy(5),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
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
    let body = vec![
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

/// Helper: `fn h_muldiv256(a_ptr, y_ptr, d_ptr, out_ptr, round_up: u32) -> ()`
/// Packs native 4-limb `(a, y, d)` into 96 big-endian bytes, invokes
/// `Intrinsic::SystemCall(b"rattle_muldiv256")` (`SYSCALL 11`, `MULDIV256`)
/// directly, aborts (`UserAbort`) on status 1 (div-by-zero), status 2
/// (overflow), or any non-zero status, and decodes the 32-byte BE quotient
/// into native 4-limb `out_ptr`.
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

/// Shared setup statements inside `VaultWorkspace` (term 0) for `mint`/`redeem`:
/// resolves all 4 static keys and all 12 workspace slot pointers, decodes the
/// 32-byte BE `shares` input from `input_ref` (local 3), reads all 4 Morpho
/// storage slots, and initializes `one = U256::ONE`.
fn workspace_init_and_read_stmts(
    assets_key_len: u64,
    supply_key_len: u64,
    user_key_len: u64,
    vshares_key_len: u64,
) -> Vec<Statement> {
    vec![
        Statement::Assign(5, Rvalue::StaticPointer(ID_STATIC_KEY_ASSETS)),
        Statement::Assign(6, Rvalue::StaticPointer(ID_STATIC_KEY_SUPPLY)),
        Statement::Assign(7, Rvalue::StaticPointer(ID_STATIC_KEY_USER)),
        Statement::Assign(8, Rvalue::StaticPointer(ID_STATIC_KEY_VSHARES)),
        Statement::Assign(9, Rvalue::AddressOf(place_field(4, 0, WS_SHARES))),
        Statement::Assign(10, Rvalue::AddressOf(place_field(4, 0, WS_TOTAL_ASSETS))),
        Statement::Assign(11, Rvalue::AddressOf(place_field(4, 0, WS_TOTAL_SUPPLY))),
        Statement::Assign(12, Rvalue::AddressOf(place_field(4, 0, WS_USER_SHARES))),
        Statement::Assign(13, Rvalue::AddressOf(place_field(4, 0, WS_VIRTUAL_SHARES))),
        Statement::Assign(14, Rvalue::AddressOf(place_field(4, 0, WS_ONE))),
        Statement::Assign(15, Rvalue::AddressOf(place_field(4, 0, WS_TOTAL_SHARES))),
        Statement::Assign(16, Rvalue::AddressOf(place_field(4, 0, WS_ASSETS_PLUS_ONE))),
        Statement::Assign(17, Rvalue::AddressOf(place_field(4, 0, WS_ASSETS_DELTA))),
        Statement::Assign(
            18,
            Rvalue::AddressOf(place_field(4, 0, WS_NEW_TOTAL_ASSETS)),
        ),
        Statement::Assign(
            19,
            Rvalue::AddressOf(place_field(4, 0, WS_NEW_TOTAL_SUPPLY)),
        ),
        Statement::Assign(20, Rvalue::AddressOf(place_field(4, 0, WS_NEW_USER_SHARES))),
        // Decode 32-byte BE `shares` from raw entry Heap buffer into native limbs.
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

/// Emit canonical 64-byte big-endian log `[assets_be32 || shares_be32]` via
/// `report` and write the 32-byte big-endian `assets` result (`required_assets`
/// or `withdrawn_assets`) in-place into `input_ref` (local 3).
fn emit_event_and_write_return_stmts(
    ev_ptr_local: u32,
    ev_assets_local: u32,
    ev_shares_local: u32,
    report_res_local: u32,
) -> Vec<Statement> {
    // Generics term 2 = EventPairU256 (Record [U256Slot, U256Slot], 64B).
    // Local 17 = p_assets_delta, Local 9 = p_shares.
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
                    vec![Operand::Copy(17), Operand::Copy(ev_assets_local)],
                ),
                Statement::Call(
                    21,
                    FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
                    vec![Operand::Copy(9), Operand::Copy(ev_shares_local)],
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
        // Write 32-byte BE result (`required_assets` or `withdrawn_assets`) in-place
        // to the entry Heap buffer at `input_ref` (local 3).
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_SWAP_U256, Vec::new()),
            vec![Operand::Copy(17), Operand::Copy(3)],
        ),
    ]
}

fn build_mint_fn(
    assets_key_len: u64,
    supply_key_len: u64,
    user_key_len: u64,
    vshares_key_len: u64,
) -> Function {
    // fn a_mint(input_ptr: u32, input_len: u32) -> u64 (return descriptor: ptr | (32 << 32))
    //   required_assets = ceil(shares * (total_assets + 1) / (total_supply + virtual_shares))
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
        // assets_plus_one = total_assets + 1 (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(10), Operand::Copy(14), Operand::Copy(16)],
        ),
        // required_assets = mul_div_up(shares, total_assets + 1, total_shares) via MULDIV256 (ID 11)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_MULDIV256, Vec::new()),
            vec![
                Operand::Copy(9),
                Operand::Copy(16),
                Operand::Copy(15),
                Operand::Copy(17),
                Operand::Constant(Ty::Int(IntTy::U32), 1), // round_up = 1 (ceil)
            ],
        ),
        // new_total_assets = total_assets + required_assets (checked 256-bit + uint128 Morpho bound)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(10), Operand::Copy(17), Operand::Copy(18)],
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
        // new_total_supply = total_supply + shares (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(11), Operand::Copy(9), Operand::Copy(19)],
        ),
        // new_user_shares = user_shares + shares (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(12), Operand::Copy(9), Operand::Copy(20)],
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
        id: ID_FN_MINT,
        name: "a_mint".to_string(),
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
            Ty::RawPointer,      // 9: p_shares
            Ty::RawPointer,      // 10: p_total_assets
            Ty::RawPointer,      // 11: p_total_supply
            Ty::RawPointer,      // 12: p_user_shares
            Ty::RawPointer,      // 13: p_virtual_shares
            Ty::RawPointer,      // 14: p_one
            Ty::RawPointer,      // 15: p_total_shares
            Ty::RawPointer,      // 16: p_assets_plus_one
            Ty::RawPointer,      // 17: p_required_assets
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

fn build_redeem_fn(
    assets_key_len: u64,
    supply_key_len: u64,
    user_key_len: u64,
    vshares_key_len: u64,
) -> Function {
    // fn b_redeem(input_ptr: u32, input_len: u32) -> u64 (return descriptor: ptr | (32 << 32))
    //   withdrawn_assets = floor(shares * (total_assets + 1) / (total_supply + virtual_shares))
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
        // assets_plus_one = total_assets + 1 (checked 256-bit)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_ADD_CHECKED, Vec::new()),
            vec![Operand::Copy(10), Operand::Copy(14), Operand::Copy(16)],
        ),
        // withdrawn_assets = mul_div_down(shares, total_assets + 1, total_shares) via MULDIV256 (ID 11)
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_MULDIV256, Vec::new()),
            vec![
                Operand::Copy(9),
                Operand::Copy(16),
                Operand::Copy(15),
                Operand::Copy(17),
                Operand::Constant(Ty::Int(IntTy::U32), 0), // round_up = 0 (floor)
            ],
        ),
        // Enforce Morpho uint128 assets bound (`assets.toUint128()`).
        Statement::Assign(22, Rvalue::Load(place_field(17, 1, 0))),
        Statement::Assign(23, Rvalue::Load(place_field(17, 1, 1))),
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
        //   user_shares >= shares, total_supply >= shares, total_assets >= withdrawn_assets.
        Statement::Call(
            26,
            FunctionRef::Function(ID_FN_U256_LT, Vec::new()),
            vec![Operand::Copy(12), Operand::Copy(9)],
        ),
        Statement::Cond(
            Operand::Copy(26),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        Statement::Call(
            26,
            FunctionRef::Function(ID_FN_U256_LT, Vec::new()),
            vec![Operand::Copy(11), Operand::Copy(9)],
        ),
        Statement::Cond(
            Operand::Copy(26),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        Statement::Call(
            26,
            FunctionRef::Function(ID_FN_U256_LT, Vec::new()),
            vec![Operand::Copy(10), Operand::Copy(17)],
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
            vec![Operand::Copy(10), Operand::Copy(17), Operand::Copy(18)],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_SUB_CHECKED, Vec::new()),
            vec![Operand::Copy(11), Operand::Copy(9), Operand::Copy(19)],
        ),
        Statement::Call(
            21,
            FunctionRef::Function(ID_FN_U256_SUB_CHECKED, Vec::new()),
            vec![Operand::Copy(12), Operand::Copy(9), Operand::Copy(20)],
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
        id: ID_FN_REDEEM,
        name: "b_redeem".to_string(),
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
            Ty::RawPointer,      // 9: p_shares
            Ty::RawPointer,      // 10: p_total_assets
            Ty::RawPointer,      // 11: p_total_supply
            Ty::RawPointer,      // 12: p_user_shares
            Ty::RawPointer,      // 13: p_virtual_shares
            Ty::RawPointer,      // 14: p_one
            Ty::RawPointer,      // 15: p_total_shares
            Ty::RawPointer,      // 16: p_assets_plus_one
            Ty::RawPointer,      // 17: p_withdrawn_assets
            Ty::RawPointer,      // 18: p_new_total_assets
            Ty::RawPointer,      // 19: p_new_total_supply
            Ty::RawPointer,      // 20: p_new_user_shares
            Ty::Unit,            // 21: unit_tmp
            Ty::Int(IntTy::U64), // 22: withdrawn_assets.limb0
            Ty::Int(IntTy::U64), // 23: withdrawn_assets.limb1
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

struct LoweredMorphoMintRedeemSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    function_count: usize,
    code_bytes: usize,
    static_count: usize,
    key_lengths: [usize; 4],
}

fn build_lowered_morpho_mint_redeem_slice() -> LoweredMorphoMintRedeemSlice {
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
            build_mint_fn(
                k_assets.len() as u64,
                k_supply.len() as u64,
                k_user.len() as u64,
                k_vshares.len() as u64,
            ),
            build_redeem_fn(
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
        roots: vec![ID_FN_MINT, ID_FN_REDEEM, ID_FN_WARMUP_VIEW],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("full-width U256 Morpho mint/redeem MIR lowers");
    assert_eq!(lowered.image.functions.len(), 10);
    assert_eq!(
        lowered.entry_points,
        vec![FN_MINT_IDX, FN_REDEEM_IDX, FN_WARMUP_VIEW_IDX]
    );

    // Confirm `h_muldiv256` directly emits `SYSCALL 11` (`MULDIV256`) with no bytecode patching.
    let expected_muldiv_instr = [
        (Opcode::Syscall.to_u16() & 0xFF) as u8,
        (Opcode::Syscall.to_u16() >> 8) as u8,
        (v1::MULDIV256 as u16 & 0xFF) as u8,
        (v1::MULDIV256 as u16 >> 8) as u8,
    ];
    assert!(
        lowered
            .image
            .code
            .windows(4)
            .any(|w| w == expected_muldiv_instr),
        "lowered code section must contain direct SYSCALL 11 (MULDIV256)"
    );

    lowered.image.exports = vec![
        ExportEntry {
            selector_id: SEL_MINT,
            func_idx: FN_MINT_IDX,
            flags: 0,
        },
        ExportEntry {
            selector_id: SEL_REDEEM,
            func_idx: FN_REDEEM_IDX,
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
        .expect("lowered U256 mint/redeem .rvm container must pass vm_interp::validate_bytecode");
    assert_eq!(validated.exports().len(), 3);
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered U256 mint/redeem .rvm container must pass manifest-free validation");
    let program_id = canonical_bytecode_hash(&bytecode).expect("canonical bytecode hash");

    LoweredMorphoMintRedeemSlice {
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

/// Execute full-width U256 `mint(shares)`: run VM first to compute exact
/// ceiling-rounded `required_assets` and stage storage writes, then pull
/// `required_assets` via `MemoryAssetPort::transfer_from` and commit storage;
/// roll back both asset port (balances + finite allowances) and buffered VM
/// storage/logs atomically on any failure.
fn execute_staged_mint_u256(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    asset_port: &mut MemoryAssetPort,
    caller: Address,
    shares: U256,
    budget: Gas,
) -> Result<(U256, [u8; 32], Gas), ErrorCode> {
    let raw_input = shares.to_be_bytes();
    match run_vm_u256_entry(bytecode, host, FN_MINT_IDX, &raw_input, budget) {
        Ok((required_assets, ret_bytes, gas_used)) => {
            let mut cs = host.take_change_set(&ret_bytes);
            let asset_snapshot = asset_port.clone();
            if asset_port
                .transfer_from(VAULT_ADDR, caller, VAULT_ADDR, required_assets)
                .is_err()
            {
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
            Ok((required_assets, ret_bytes, gas_used))
        }
        Err(code) => {
            host.finish_vm_failure(code);
            Err(code)
        }
    }
}

/// Execute full-width U256 `redeem(shares)`: run VM first to compute exact
/// floor-rounded `withdrawn_assets` and stage storage writes, apply
/// `MemoryAssetPort::transfer` only after VM success, and roll back storage +
/// asset port atomically on any failure.
fn execute_staged_redeem_u256(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    asset_port: &mut MemoryAssetPort,
    receiver: Address,
    shares: U256,
    budget: Gas,
) -> Result<(U256, [u8; 32], Gas), ErrorCode> {
    let raw_input = shares.to_be_bytes();
    match run_vm_u256_entry(bytecode, host, FN_REDEEM_IDX, &raw_input, budget) {
        Ok((withdrawn_assets, ret_bytes, gas_used)) => {
            let mut cs = host.take_change_set(&ret_bytes);
            let asset_snapshot = asset_port.clone();
            if asset_port
                .transfer(VAULT_ADDR, receiver, withdrawn_assets)
                .is_err()
            {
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
            Ok((withdrawn_assets, ret_bytes, gas_used))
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
fn lowered_morpho_u256_mint_redeem_matches_reference_oracle_and_measures_cold_warm_gas() {
    let slice = build_lowered_morpho_mint_redeem_slice();

    // Verify full-width inputs exceed u64::MAX / u128::MAX and require 512-bit intermediates.
    assert!(INITIAL_TOTAL_ASSETS > U256::from_u64(u64::MAX));
    assert!(MINT_SHARES > U256::from_u128(u128::MAX));
    assert!(REDEEM_SHARES > U256::from_u128(u128::MAX));
    let initial_supply = INITIAL_ALICE_SHARES
        .checked_add(INITIAL_BOB_SHARES)
        .expect("initial supply");
    assert!(initial_supply > U256::from_u128(u128::MAX));
    let virtual_shares = erc4626::virtual_shares_for_decimals(ASSET_DECIMALS);
    assert!(
        MINT_SHARES
            .checked_mul(INITIAL_TOTAL_ASSETS.checked_add(U256::ONE).expect("ta + 1"))
            .is_err(),
        "mint intermediate product must overflow 256 bits (strictly requires 512-bit MULDIV256)"
    );

    // 1. Run independent Rust reference oracle (`rattle_morpho_v2::erc4626`).
    let mut ref_storage = MemoryStorage::new();
    let mut ref_asset = seed_vault_state_u256(&mut ref_storage);
    let mut ref_adapters = MockAdapterPort::new();
    let ref_registry = MockAdapterRegistry::default();
    let ref_gates = AllowAllPredicate;
    let ctx = VaultContextV1::new(VAULT_ADDR, INITIAL_NOW);

    let previewed_mint_assets = erc4626::preview_mint(
        &ref_storage,
        &mut ref_asset,
        &ref_adapters,
        &ref_gates,
        VAULT_ADDR,
        INITIAL_NOW,
        MINT_SHARES,
    )
    .expect("reference preview_mint");
    let mint_floor = MINT_SHARES
        .mul_div_down(
            INITIAL_TOTAL_ASSETS.checked_add(U256::ONE).expect("ta+1"),
            initial_supply.checked_add(virtual_shares).expect("sup+vs"),
        )
        .expect("mint floor");
    let expected_mint_assets = erc4626::mint(
        &mut ref_storage,
        &mut ref_asset,
        &mut ref_adapters,
        &ref_registry,
        &ref_gates,
        &ctx,
        &MintRequestV1 {
            caller: ALICE_ADDR,
            on_behalf: ALICE_ADDR,
            shares: MINT_SHARES,
        },
    )
    .expect("reference full-width mint");
    erc4626::clear_first_total_assets(&mut ref_storage);

    assert_eq!(expected_mint_assets, previewed_mint_assets);
    assert_eq!(
        expected_mint_assets,
        mint_floor.checked_add(U256::ONE).expect("floor + 1"),
        "mint vector must exercise non-zero remainder ceiling rounding"
    );
    assert!(expected_mint_assets > U256::from_u64(u64::MAX));

    let ref_after_mint_assets = fees::total_assets(&ref_storage);
    let ref_after_mint_supply = share_token::total_supply(&ref_storage);
    let ref_after_mint_alice = share_token::balance_of(&ref_storage, ALICE_ADDR);
    assert_eq!(
        ref_after_mint_assets,
        INITIAL_TOTAL_ASSETS
            .checked_add(expected_mint_assets)
            .expect("ta + mint_assets")
    );
    assert_eq!(
        ref_after_mint_supply,
        initial_supply
            .checked_add(MINT_SHARES)
            .expect("sup + mint_shares")
    );
    assert_eq!(
        ref_after_mint_alice,
        INITIAL_ALICE_SHARES
            .checked_add(MINT_SHARES)
            .expect("alice + mint_shares")
    );

    assert!(
        REDEEM_SHARES
            .checked_mul(
                ref_after_mint_assets
                    .checked_add(U256::ONE)
                    .expect("ta + 1")
            )
            .is_err(),
        "redeem intermediate product must overflow 256 bits (strictly requires 512-bit MULDIV256)"
    );
    let previewed_redeem_assets = erc4626::preview_redeem(
        &ref_storage,
        &mut ref_asset,
        &ref_adapters,
        &ref_gates,
        VAULT_ADDR,
        INITIAL_NOW,
        REDEEM_SHARES,
    )
    .expect("reference preview_redeem");
    let redeem_ceil = REDEEM_SHARES
        .mul_div_up(
            ref_after_mint_assets.checked_add(U256::ONE).expect("ta+1"),
            ref_after_mint_supply
                .checked_add(virtual_shares)
                .expect("sup+vs"),
        )
        .expect("redeem ceil");
    let expected_redeem_assets = erc4626::redeem(
        &mut ref_storage,
        &mut ref_asset,
        &mut ref_adapters,
        &ref_registry,
        &ref_gates,
        &ctx,
        &RedeemRequestV1 {
            caller: ALICE_ADDR,
            receiver: ALICE_ADDR,
            owner: ALICE_ADDR,
            shares: REDEEM_SHARES,
        },
    )
    .expect("reference full-width redeem");
    erc4626::clear_first_total_assets(&mut ref_storage);

    assert_eq!(expected_redeem_assets, previewed_redeem_assets);
    assert_eq!(
        expected_redeem_assets
            .checked_add(U256::ONE)
            .expect("floor + 1"),
        redeem_ceil,
        "redeem vector must exercise non-zero remainder floor rounding"
    );
    assert!(expected_redeem_assets > U256::from_u64(u64::MAX));

    let ref_after_redeem_assets = fees::total_assets(&ref_storage);
    let ref_after_redeem_supply = share_token::total_supply(&ref_storage);
    let ref_after_redeem_alice = share_token::balance_of(&ref_storage, ALICE_ADDR);
    assert_eq!(
        ref_after_redeem_assets,
        ref_after_mint_assets
            .checked_sub(expected_redeem_assets)
            .expect("ta - redeem_assets")
    );
    assert_eq!(
        ref_after_redeem_supply,
        ref_after_mint_supply
            .checked_sub(REDEEM_SHARES)
            .expect("sup - redeem_shares")
    );
    assert_eq!(
        ref_after_redeem_alice,
        ref_after_mint_alice
            .checked_sub(REDEEM_SHARES)
            .expect("alice - redeem_shares")
    );

    // 2. COLD mint (fresh NearHost / empty warm_keys against seeded pre-state).
    let cold_mint_kv = Rc::new(RefCell::new(KvState::default()));
    let mut cold_mint_view = NamespacedKvView::new(cold_mint_kv.clone(), slice.program_id);
    let mut cold_mint_port = seed_vault_state_u256(&mut cold_mint_view);
    let pre_mint_entries = cold_mint_kv.borrow().entries.clone();
    let pre_mint_port = cold_mint_port.clone();
    let mut cold_mint_host = NearHost::new(
        TestNearBackend::new(cold_mint_kv.clone()),
        slice.program_id,
        false,
    );

    let (vm_mint_assets_cold, vm_mint_bytes_cold, cold_mint_gas) = execute_staged_mint_u256(
        &slice.bytecode,
        &mut cold_mint_host,
        &mut cold_mint_port,
        ALICE_ADDR,
        MINT_SHARES,
        VM_GAS_BUDGET,
    )
    .expect("cold full-width mint succeeds");
    assert_eq!(vm_mint_assets_cold, expected_mint_assets);
    assert_eq!(vm_mint_bytes_cold, expected_mint_assets.to_be_bytes());
    assert_eq!(cold_mint_kv.borrow().muldiv_calls, 1);
    assert_ne!(cold_mint_kv.borrow().entries, pre_mint_entries);
    assert_ne!(cold_mint_port, pre_mint_port);
    assert_eq!(fees::total_assets(&cold_mint_view), ref_after_mint_assets);
    assert_eq!(
        share_token::total_supply(&cold_mint_view),
        ref_after_mint_supply
    );
    assert_eq!(
        share_token::balance_of(&cold_mint_view, ALICE_ADDR),
        ref_after_mint_alice
    );
    assert_eq!(erc4626::virtual_shares(&cold_mint_view), virtual_shares);
    assert_eq!(
        cold_mint_view.get(&scalar_key(fees::MODULE, "total_assets")),
        Some(ref_after_mint_assets.to_be_bytes().to_vec())
    );
    assert_eq!(
        cold_mint_view.get(&scalar_key(share_token::MODULE, "total_supply")),
        Some(ref_after_mint_supply.to_be_bytes().to_vec())
    );
    assert_eq!(
        cold_mint_view.get(&map_key(share_token::MODULE, "balance_of", &ALICE_ADDR)),
        Some(ref_after_mint_alice.to_be_bytes().to_vec())
    );
    assert_eq!(
        cold_mint_port.raw_balance(ALICE_ADDR),
        INITIAL_ALICE_ASSETS
            .checked_sub(expected_mint_assets)
            .expect("alice bal")
    );
    assert_eq!(
        cold_mint_port.raw_balance(VAULT_ADDR),
        ref_after_mint_assets
    );
    assert_eq!(
        cold_mint_port.allowance(ALICE_ADDR, VAULT_ADDR),
        INITIAL_ALICE_ALLOWANCE
            .checked_sub(expected_mint_assets)
            .expect("allowance")
    );
    assert_eq!(
        cold_mint_kv.borrow().logs,
        vec![encode_u256_event_pair(expected_mint_assets, MINT_SHARES)]
    );

    // 3. WARM mint (same pre-state, warmed via read-only `c_warmup_view` on the same NearHost).
    let warm_mint_kv = Rc::new(RefCell::new(KvState::default()));
    let mut warm_mint_view = NamespacedKvView::new(warm_mint_kv.clone(), slice.program_id);
    let mut warm_mint_port = seed_vault_state_u256(&mut warm_mint_view);
    let mut warm_mint_host = NearHost::new(
        TestNearBackend::new(warm_mint_kv.clone()),
        slice.program_id,
        false,
    );
    let (warmed_assets, warmed_assets_bytes, warmup_gas) = run_vm_u256_entry(
        &slice.bytecode,
        &mut warm_mint_host,
        FN_WARMUP_VIEW_IDX,
        &[0u8; 32],
        VM_GAS_BUDGET,
    )
    .expect("warmup view succeeds");
    assert_eq!(warmed_assets, INITIAL_TOTAL_ASSETS);
    assert_eq!(warmed_assets_bytes, INITIAL_TOTAL_ASSETS.to_be_bytes());
    assert_eq!(warm_mint_kv.borrow().muldiv_calls, 0);

    let (vm_mint_assets_warm, vm_mint_bytes_warm, warm_mint_gas) = execute_staged_mint_u256(
        &slice.bytecode,
        &mut warm_mint_host,
        &mut warm_mint_port,
        ALICE_ADDR,
        MINT_SHARES,
        VM_GAS_BUDGET,
    )
    .expect("warm full-width mint succeeds");
    assert_eq!(vm_mint_assets_warm, expected_mint_assets);
    assert_eq!(vm_mint_bytes_warm, expected_mint_assets.to_be_bytes());
    assert_eq!(warm_mint_kv.borrow().muldiv_calls, 1);
    assert_eq!(warm_mint_kv.borrow().entries, cold_mint_kv.borrow().entries);
    assert_eq!(warm_mint_port, cold_mint_port);

    // 4. COLD redeem (fresh NearHost against post-mint state).
    let post_mint_entries = cold_mint_kv.borrow().entries.clone();
    let cold_rd_kv = Rc::new(RefCell::new(KvState {
        entries: post_mint_entries.clone(),
        ..Default::default()
    }));
    let cold_rd_view = NamespacedKvView::new(cold_rd_kv.clone(), slice.program_id);
    let mut cold_rd_port = cold_mint_port.clone();
    let mut cold_rd_host = NearHost::new(
        TestNearBackend::new(cold_rd_kv.clone()),
        slice.program_id,
        false,
    );

    let (vm_redeem_assets_cold, vm_redeem_bytes_cold, cold_redeem_gas) =
        execute_staged_redeem_u256(
            &slice.bytecode,
            &mut cold_rd_host,
            &mut cold_rd_port,
            ALICE_ADDR,
            REDEEM_SHARES,
            VM_GAS_BUDGET,
        )
        .expect("cold full-width redeem succeeds");
    assert_eq!(vm_redeem_assets_cold, expected_redeem_assets);
    assert_eq!(vm_redeem_bytes_cold, expected_redeem_assets.to_be_bytes());
    assert_eq!(cold_rd_kv.borrow().muldiv_calls, 1);
    assert_ne!(cold_rd_kv.borrow().entries, post_mint_entries);
    assert_ne!(cold_rd_port, cold_mint_port);
    assert_eq!(fees::total_assets(&cold_rd_view), ref_after_redeem_assets);
    assert_eq!(
        share_token::total_supply(&cold_rd_view),
        ref_after_redeem_supply
    );
    assert_eq!(
        share_token::balance_of(&cold_rd_view, ALICE_ADDR),
        ref_after_redeem_alice
    );
    assert_eq!(cold_rd_port, ref_asset);
    assert_eq!(
        cold_rd_kv.borrow().logs,
        vec![encode_u256_event_pair(
            expected_redeem_assets,
            REDEEM_SHARES
        )]
    );

    // 5. WARM redeem: both back-to-back on the mint-warmed host and on a
    // separate host warmed via `c_warmup_view` yield identical gas and state.
    let (vm_redeem_assets_warm, vm_redeem_bytes_warm, warm_redeem_gas) =
        execute_staged_redeem_u256(
            &slice.bytecode,
            &mut warm_mint_host,
            &mut warm_mint_port,
            ALICE_ADDR,
            REDEEM_SHARES,
            VM_GAS_BUDGET,
        )
        .expect("warm full-width redeem succeeds");
    assert_eq!(vm_redeem_assets_warm, expected_redeem_assets);
    assert_eq!(vm_redeem_bytes_warm, expected_redeem_assets.to_be_bytes());
    assert_eq!(warm_mint_kv.borrow().muldiv_calls, 2);
    assert_eq!(warm_mint_kv.borrow().entries, cold_rd_kv.borrow().entries);
    assert_eq!(warm_mint_port, ref_asset);

    let warm_rd_view_kv = Rc::new(RefCell::new(KvState {
        entries: post_mint_entries,
        ..Default::default()
    }));
    let mut warm_rd_view_port = cold_mint_port.clone();
    let mut warm_rd_view_host = NearHost::new(
        TestNearBackend::new(warm_rd_view_kv.clone()),
        slice.program_id,
        false,
    );
    let (warmed_post_mint_assets, _, warmup_gas_2) = run_vm_u256_entry(
        &slice.bytecode,
        &mut warm_rd_view_host,
        FN_WARMUP_VIEW_IDX,
        &[0u8; 32],
        VM_GAS_BUDGET,
    )
    .expect("post-mint warmup view");
    assert_eq!(warmed_post_mint_assets, ref_after_mint_assets);
    assert_eq!(warmup_gas_2, warmup_gas);
    let (vm_redeem_assets_warm_2, _, warm_redeem_gas_2) = execute_staged_redeem_u256(
        &slice.bytecode,
        &mut warm_rd_view_host,
        &mut warm_rd_view_port,
        ALICE_ADDR,
        REDEEM_SHARES,
        VM_GAS_BUDGET,
    )
    .expect("view-warmed full-width redeem succeeds");
    assert_eq!(vm_redeem_assets_warm_2, expected_redeem_assets);
    assert_eq!(warm_redeem_gas_2, warm_redeem_gas);
    assert_eq!(
        warm_rd_view_kv.borrow().entries,
        cold_rd_kv.borrow().entries
    );
    assert_eq!(warm_rd_view_port, ref_asset);

    // 6. Repeat COLD mint on a fresh host to prove exact determinism.
    let cold_mint_kv_2 = Rc::new(RefCell::new(KvState::default()));
    let mut cold_mint_view_2 = NamespacedKvView::new(cold_mint_kv_2.clone(), slice.program_id);
    let mut cold_mint_port_2 = seed_vault_state_u256(&mut cold_mint_view_2);
    let mut cold_mint_host_2 = NearHost::new(
        TestNearBackend::new(cold_mint_kv_2.clone()),
        slice.program_id,
        false,
    );
    let (vm_mint_assets_cold_2, _, cold_mint_gas_2) = execute_staged_mint_u256(
        &slice.bytecode,
        &mut cold_mint_host_2,
        &mut cold_mint_port_2,
        ALICE_ADDR,
        MINT_SHARES,
        VM_GAS_BUDGET,
    )
    .expect("second cold mint");
    assert_eq!(vm_mint_assets_cold_2, vm_mint_assets_cold);
    assert_eq!(cold_mint_gas_2, cold_mint_gas);

    // 7. Verify warm < cold and exact `gas-v1` cold-vs-warm storage delta.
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
        "MORPHO_MINT_REDEEM_U256_SLICE_METRICS: rvm_bytes={} funcs={} code_bytes={} statics={} key_lens={:?}",
        slice.bytecode.len(),
        slice.function_count,
        slice.code_bytes,
        slice.static_count,
        slice.key_lengths,
    );
    std::println!(
        "MORPHO_MINT_REDEEM_U256_GAS_MEASUREMENTS: warmup_view={} mint_cold={} mint_warm={} redeem_cold={} redeem_warm={} expected_delta={} muldiv256_syscall={}",
        warmup_gas,
        cold_mint_gas,
        warm_mint_gas,
        cold_redeem_gas,
        warm_redeem_gas,
        expected_delta,
        computed_muldiv_cost,
    );

    assert_eq!(slice.bytecode.len(), PINNED_RVM_BYTES);
    assert_eq!(slice.code_bytes, PINNED_CODE_BYTES);
    assert!(warm_mint_gas < cold_mint_gas);
    assert!(warm_redeem_gas < cold_redeem_gas);
    assert_eq!(cold_mint_gas - warm_mint_gas, expected_delta);
    assert_eq!(cold_redeem_gas - warm_redeem_gas, expected_delta);
    assert_eq!(expected_delta, PINNED_COLD_WARM_DELTA_GAS);
    assert_eq!(warmup_gas, PINNED_WARMUP_VIEW_GAS);
    assert_eq!(cold_mint_gas, PINNED_MINT_COLD_GAS);
    assert_eq!(warm_mint_gas, PINNED_MINT_WARM_GAS);
    assert_eq!(cold_redeem_gas, PINNED_REDEEM_COLD_GAS);
    assert_eq!(warm_redeem_gas, PINNED_REDEEM_WARM_GAS);
    assert_eq!(computed_muldiv_cost, EXPECTED_MULDIV256_SYSCALL_GAS);
}

#[test]
fn failing_u256_mint_redeem_paths_trap_and_roll_back_storage_and_asset_port() {
    let slice = build_lowered_morpho_mint_redeem_slice();

    // Seed baseline full-width state.
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut port = seed_vault_state_u256(&mut view);
    let initial_entries = kv.borrow().entries.clone();
    let initial_port = port.clone();

    // Case 1: Invalid / short / empty / overlong entry inputs abort with UserAbort.
    for (entry_fn, bad_input) in [
        (FN_MINT_IDX, &[][..]),
        (FN_MINT_IDX, &1234u64.to_be_bytes()[..]),
        (FN_MINT_IDX, &[0xAB; 40][..]),
        (FN_REDEEM_IDX, &[][..]),
        (FN_REDEEM_IDX, &1234u64.to_be_bytes()[..]),
        (FN_REDEEM_IDX, &[0xCD; 40][..]),
        (FN_WARMUP_VIEW_IDX, &1234u64.to_be_bytes()[..]),
    ] {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = run_vm_u256_entry(
            &slice.bytecode,
            &mut host,
            entry_fn,
            bad_input,
            VM_GAS_BUDGET,
        )
        .expect_err("malformed entry input length must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 2: Corrupted non-32-byte storage slot aborts in `h_read_u256` with UserAbort.
    {
        let bad_kv = Rc::new(RefCell::new(KvState {
            entries: initial_entries.clone(),
            ..Default::default()
        }));
        let mut bad_view = NamespacedKvView::new(bad_kv.clone(), slice.program_id);
        bad_view.put(&scalar_key(fees::MODULE, "total_assets"), &[0x01; 16]);
        let snap_entries = bad_kv.borrow().entries.clone();
        let mut bad_port = port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(bad_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host,
            &mut bad_port,
            ALICE_ADDR,
            MINT_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("non-32-byte storage slot must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(bad_kv.borrow().entries, snap_entries);
        assert_eq!(bad_port, initial_port);
        assert!(bad_kv.borrow().logs.is_empty());
    }

    // Case 3: Redeem exceeds Alice's full-width share balance (while <= total_supply) -> UserAbort.
    {
        let excess_shares = INITIAL_ALICE_SHARES
            .checked_add(U256::ONE)
            .expect("alice + 1");
        let calls_before = kv.borrow().muldiv_calls;
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_redeem_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            excess_shares,
            VM_GAS_BUDGET,
        )
        .expect_err("redeem above user shares must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().muldiv_calls, calls_before + 1);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 4: Redeem exceeds total_supply (inconsistent storage where total_supply < shares <= user_shares).
    {
        let sup_kv = Rc::new(RefCell::new(KvState {
            entries: initial_entries.clone(),
            ..Default::default()
        }));
        let mut sup_view = NamespacedKvView::new(sup_kv.clone(), slice.program_id);
        let low_supply = REDEEM_SHARES.checked_sub(U256::ONE).expect("redeem - 1");
        sup_view.put(
            &scalar_key(share_token::MODULE, "total_supply"),
            &low_supply.to_be_bytes(),
        );
        let snap_entries = sup_kv.borrow().entries.clone();
        let mut sup_port = port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(sup_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_redeem_u256(
            &slice.bytecode,
            &mut host,
            &mut sup_port,
            ALICE_ADDR,
            REDEEM_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("redeem above total_supply must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(sup_kv.borrow().entries, snap_entries);
        assert_eq!(sup_port, initial_port);
        assert!(sup_kv.borrow().logs.is_empty());
    }

    // Case 5: Redeem computed assets exceed vault `total_assets` -> UserAbort.
    // With `virtual_shares = 0` and `shares == user_shares == total_supply`,
    // `floor(shares * (total_assets + 1) / total_supply) = total_assets + 1 > total_assets`.
    {
        let dry_ta_kv = Rc::new(RefCell::new(KvState::default()));
        let mut dry_ta_view = NamespacedKvView::new(dry_ta_kv.clone(), slice.program_id);
        let mut dry_ta_port = MemoryAssetPort::new(ASSET_DECIMALS);
        erc4626::initialize(
            &mut dry_ta_view,
            &dry_ta_port,
            ASSET_ADDR,
            "ZeroVShares Vault",
            "mvZVS",
            INITIAL_NOW,
        )
        .expect("init vault");
        fees::set_total_assets(&mut dry_ta_view, INITIAL_TOTAL_ASSETS).expect("set ta");
        share_token::create_shares(&mut dry_ta_view, ALICE_ADDR, INITIAL_ALICE_SHARES)
            .expect("seed alice");
        // Zero out virtual_shares so denominator == total_supply.
        dry_ta_view.put(
            &scalar_key(erc4626::MODULE, "virtual_shares"),
            &U256::ZERO.to_be_bytes(),
        );
        dry_ta_port
            .mint(VAULT_ADDR, INITIAL_TOTAL_ASSETS)
            .expect("mint vault");

        let snap_entries = dry_ta_kv.borrow().entries.clone();
        let snap_port = dry_ta_port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(dry_ta_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_redeem_u256(
            &slice.bytecode,
            &mut host,
            &mut dry_ta_port,
            ALICE_ADDR,
            INITIAL_ALICE_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("redeem requiring total_assets + 1 must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(dry_ta_kv.borrow().muldiv_calls, 1);
        assert_eq!(dry_ta_kv.borrow().entries, snap_entries);
        assert_eq!(dry_ta_port, snap_port);
        assert!(dry_ta_kv.borrow().logs.is_empty());
    }

    // Case 6: MULDIV256 status 1 (division by zero) inside both `mint` and `redeem`
    // when `total_supply == 0` and `virtual_shares == 0` (uninitialized vault storage).
    {
        let div0_kv = Rc::new(RefCell::new(KvState::default()));
        let mut div0_port = port.clone();
        let mut host_mint = NearHost::new(
            TestNearBackend::new(div0_kv.clone()),
            slice.program_id,
            false,
        );
        let err_mint = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host_mint,
            &mut div0_port,
            ALICE_ADDR,
            MINT_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("mint with zero denominator (status 1) must abort");
        assert_eq!(err_mint, ErrorCode::UserAbort);
        assert_eq!(div0_kv.borrow().muldiv_calls, 1);
        assert!(div0_kv.borrow().entries.is_empty());
        assert_eq!(div0_port, initial_port);
        assert!(div0_kv.borrow().logs.is_empty());

        let mut host_redeem = NearHost::new(
            TestNearBackend::new(div0_kv.clone()),
            slice.program_id,
            false,
        );
        let err_redeem = execute_staged_redeem_u256(
            &slice.bytecode,
            &mut host_redeem,
            &mut div0_port,
            ALICE_ADDR,
            REDEEM_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("redeem with zero denominator (status 1) must abort");
        assert_eq!(err_redeem, ErrorCode::UserAbort);
        assert_eq!(div0_kv.borrow().muldiv_calls, 2);
        assert!(div0_kv.borrow().entries.is_empty());
        assert_eq!(div0_port, initial_port);
        assert!(div0_kv.borrow().logs.is_empty());
    }

    // Case 7: MULDIV256 status 2 (quotient >= 2^256 overflow) inside both `mint` and `redeem`.
    // total_supply = 0, virtual_shares = 1 (18-decimal asset), total_assets = 2^64, shares = 2^200
    // => shares * (total_assets + 1) / 1 >= 2^264 >= 2^256.
    {
        let ovf_kv = Rc::new(RefCell::new(KvState::default()));
        let mut ovf_view = NamespacedKvView::new(ovf_kv.clone(), slice.program_id);
        let mut ovf_port = MemoryAssetPort::new(18);
        erc4626::initialize(
            &mut ovf_view,
            &ovf_port,
            ASSET_ADDR,
            "Overflow Vault",
            "mvOVF",
            INITIAL_NOW,
        )
        .expect("init ovf vault");
        fees::set_total_assets(&mut ovf_view, u256_from_be_limbs([0, 0, 1, 0]))
            .expect("seed 2^64 total_assets");
        let huge_shares = u256_from_be_limbs([1u64 << 8, 0, 0, 0]); // 2^200
        let snap_entries = ovf_kv.borrow().entries.clone();
        let snap_port = ovf_port.clone();

        let mut host_mint = NearHost::new(
            TestNearBackend::new(ovf_kv.clone()),
            slice.program_id,
            false,
        );
        let err_mint = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host_mint,
            &mut ovf_port,
            ALICE_ADDR,
            huge_shares,
            VM_GAS_BUDGET,
        )
        .expect_err("mint MULDIV256 status 2 overflow must abort");
        assert_eq!(err_mint, ErrorCode::UserAbort);
        assert_eq!(ovf_kv.borrow().muldiv_calls, 1);
        assert_eq!(ovf_kv.borrow().entries, snap_entries);
        assert_eq!(ovf_port, snap_port);
        assert!(ovf_kv.borrow().logs.is_empty());

        let mut host_redeem = NearHost::new(
            TestNearBackend::new(ovf_kv.clone()),
            slice.program_id,
            false,
        );
        let err_redeem = execute_staged_redeem_u256(
            &slice.bytecode,
            &mut host_redeem,
            &mut ovf_port,
            ALICE_ADDR,
            huge_shares,
            VM_GAS_BUDGET,
        )
        .expect_err("redeem MULDIV256 status 2 overflow must abort");
        assert_eq!(err_redeem, ErrorCode::UserAbort);
        assert_eq!(ovf_kv.borrow().muldiv_calls, 2);
        assert_eq!(ovf_kv.borrow().entries, snap_entries);
        assert_eq!(ovf_port, snap_port);
        assert!(ovf_kv.borrow().logs.is_empty());
    }

    // Case 8a: 256-bit addition overflow (`total_supply + virtual_shares > U256::MAX`)
    // traps `ErrorCode::Overflow` (207) before MULDIV256.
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
        let snap_entries = add_ovf_kv.borrow().entries.clone();
        let snap_port = add_ovf_port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(add_ovf_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host,
            &mut add_ovf_port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect_err("256-bit total_supply + virtual_shares overflow must trap Overflow");
        assert_eq!(err, ErrorCode::Overflow);
        assert_eq!(add_ovf_kv.borrow().muldiv_calls, 0);
        assert_eq!(add_ovf_kv.borrow().entries, snap_entries);
        assert_eq!(add_ovf_port, snap_port);
        assert!(add_ovf_kv.borrow().logs.is_empty());
    }

    // Case 8b: 256-bit addition overflow (`total_assets + 1 > U256::MAX`) traps Overflow (207).
    {
        let ta_ovf_kv = Rc::new(RefCell::new(KvState {
            entries: initial_entries.clone(),
            ..Default::default()
        }));
        let mut ta_ovf_view = NamespacedKvView::new(ta_ovf_kv.clone(), slice.program_id);
        ta_ovf_view.put(
            &scalar_key(fees::MODULE, "total_assets"),
            &U256::MAX.to_be_bytes(),
        );
        let snap_entries = ta_ovf_kv.borrow().entries.clone();
        let mut ta_ovf_port = port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(ta_ovf_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host,
            &mut ta_ovf_port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect_err("256-bit total_assets + 1 overflow must trap Overflow");
        assert_eq!(err, ErrorCode::Overflow);
        assert_eq!(ta_ovf_kv.borrow().muldiv_calls, 0);
        assert_eq!(ta_ovf_kv.borrow().entries, snap_entries);
        assert_eq!(ta_ovf_port, initial_port);
        assert!(ta_ovf_kv.borrow().logs.is_empty());
    }

    // Case 8c: 256-bit addition overflow on `total_supply + shares` AFTER MULDIV256 succeeds.
    {
        let sup_ovf_kv = Rc::new(RefCell::new(KvState::default()));
        let mut sup_ovf_view = NamespacedKvView::new(sup_ovf_kv.clone(), slice.program_id);
        let mut sup_ovf_port = MemoryAssetPort::new(18);
        erc4626::initialize(
            &mut sup_ovf_view,
            &sup_ovf_port,
            ASSET_ADDR,
            "SupOvf Vault",
            "mvSUP",
            INITIAL_NOW,
        )
        .expect("init sup_ovf vault");
        // total_supply = U256::MAX - 1, virtual_shares = 1 => total_shares = U256::MAX (no overflow).
        // total_assets = 0 => assets_plus_one = 1.
        // mint shares = 2 => required_assets = ceil(2 * 1 / U256::MAX) = 1 (fits in u128),
        // then total_supply + shares = (U256::MAX - 1) + 2 overflows 256 bits!
        let near_max_supply = U256::MAX.checked_sub(U256::ONE).expect("max - 1");
        share_token::create_shares(&mut sup_ovf_view, ALICE_ADDR, near_max_supply)
            .expect("seed near-max supply");
        sup_ovf_port
            .mint(ALICE_ADDR, U256::from_u64(10))
            .expect("mint alice");
        sup_ovf_port.set_allowance(ALICE_ADDR, VAULT_ADDR, U256::from_u64(10));

        let snap_entries = sup_ovf_kv.borrow().entries.clone();
        let snap_port = sup_ovf_port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(sup_ovf_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host,
            &mut sup_ovf_port,
            ALICE_ADDR,
            U256::from_u64(2),
            VM_GAS_BUDGET,
        )
        .expect_err("256-bit total_supply + shares overflow must trap Overflow");
        assert_eq!(err, ErrorCode::Overflow);
        assert_eq!(sup_ovf_kv.borrow().muldiv_calls, 1);
        assert_eq!(sup_ovf_kv.borrow().entries, snap_entries);
        assert_eq!(sup_ovf_port, snap_port);
        assert!(sup_ovf_kv.borrow().logs.is_empty());
    }

    // Case 8d: 256-bit addition overflow on `total_assets + required_assets` AFTER MULDIV256 succeeds.
    {
        let ta_add_ovf_kv = Rc::new(RefCell::new(KvState::default()));
        let mut ta_add_ovf_view = NamespacedKvView::new(ta_add_ovf_kv.clone(), slice.program_id);
        let mut ta_add_ovf_port = MemoryAssetPort::new(18);
        erc4626::initialize(
            &mut ta_add_ovf_view,
            &ta_add_ovf_port,
            ASSET_ADDR,
            "TaAddOvf Vault",
            "mvTAA",
            INITIAL_NOW,
        )
        .expect("init vault");
        // total_assets = U256::MAX - 1 (bypassing u128 setter to reach 256-bit add path),
        // total_supply = 1, virtual_shares = 1 => d = 2, y = U256::MAX.
        // mint shares = 1 => required_assets = ceil(U256::MAX / 2) = 2^255.
        // total_assets + required_assets = (2^256 - 2) + 2^255 overflows 256 bits!
        ta_add_ovf_view.put(
            &scalar_key(fees::MODULE, "total_assets"),
            &U256::MAX
                .checked_sub(U256::ONE)
                .expect("max-1")
                .to_be_bytes(),
        );
        share_token::create_shares(&mut ta_add_ovf_view, ALICE_ADDR, U256::ONE)
            .expect("seed supply");

        let snap_entries = ta_add_ovf_kv.borrow().entries.clone();
        let snap_port = ta_add_ovf_port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(ta_add_ovf_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host,
            &mut ta_add_ovf_port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect_err("256-bit total_assets + required_assets overflow must trap Overflow");
        assert_eq!(err, ErrorCode::Overflow);
        assert_eq!(ta_add_ovf_kv.borrow().muldiv_calls, 1);
        assert_eq!(ta_add_ovf_kv.borrow().entries, snap_entries);
        assert_eq!(ta_add_ovf_port, snap_port);
        assert!(ta_add_ovf_kv.borrow().logs.is_empty());
    }

    // Case 9: `_totalAssets` exceeding Morpho V2's `u128::MAX` cap on `mint` aborts with UserAbort.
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
        u128_port
            .mint(ALICE_ADDR, U256::from_u64(10))
            .expect("mint");
        u128_port.set_allowance(ALICE_ADDR, VAULT_ADDR, U256::from_u64(10));

        let snap_entries = u128_kv.borrow().entries.clone();
        let snap_port = u128_port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(u128_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host,
            &mut u128_port,
            ALICE_ADDR,
            U256::ONE,
            VM_GAS_BUDGET,
        )
        .expect_err("mint causing total_assets > u128::MAX must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(u128_kv.borrow().muldiv_calls, 1);
        assert_eq!(u128_kv.borrow().entries, snap_entries);
        assert_eq!(u128_port, snap_port);
        assert!(u128_kv.borrow().logs.is_empty());
    }

    // Case 10: `redeem` computed `withdrawn_assets` exceeding `u128::MAX` aborts with UserAbort.
    {
        let u128_rd_kv = Rc::new(RefCell::new(KvState::default()));
        let mut u128_rd_view = NamespacedKvView::new(u128_rd_kv.clone(), slice.program_id);
        let mut u128_rd_port = MemoryAssetPort::new(18);
        erc4626::initialize(
            &mut u128_rd_view,
            &u128_rd_port,
            ASSET_ADDR,
            "U128 Redeem Vault",
            "mvU128R",
            INITIAL_NOW,
        )
        .expect("init vault");
        // Seed total_assets = 2^130, supply = 2, virtual_shares = 1 => redeeming 2 shares yields
        // floor(2 * (2^130 + 1) / 3) > u128::MAX.
        u128_rd_view.put(
            &scalar_key(fees::MODULE, "total_assets"),
            &u256_from_be_limbs([0, 4, 0, 0]).to_be_bytes(),
        );
        share_token::create_shares(&mut u128_rd_view, ALICE_ADDR, U256::from_u64(2))
            .expect("seed alice");
        let snap_entries = u128_rd_kv.borrow().entries.clone();
        let snap_port = u128_rd_port.clone();
        let mut host = NearHost::new(
            TestNearBackend::new(u128_rd_kv.clone()),
            slice.program_id,
            false,
        );
        let err = execute_staged_redeem_u256(
            &slice.bytecode,
            &mut host,
            &mut u128_rd_port,
            ALICE_ADDR,
            U256::from_u64(2),
            VM_GAS_BUDGET,
        )
        .expect_err("redeem with withdrawn_assets > u128::MAX must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(u128_rd_kv.borrow().muldiv_calls, 1);
        assert_eq!(u128_rd_kv.borrow().entries, snap_entries);
        assert_eq!(u128_rd_port, snap_port);
        assert!(u128_rd_kv.borrow().logs.is_empty());
    }

    // Case 11: Tight gas OutOfGas on both `mint` and `redeem` (early and exact-1-short budgets).
    for (mint_budget, redeem_budget) in [
        (30_000, 30_000),
        (PINNED_MINT_COLD_GAS - 1, PINNED_REDEEM_COLD_GAS - 1),
    ] {
        let mut host_mint =
            NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err_mint = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host_mint,
            &mut port,
            ALICE_ADDR,
            MINT_SHARES,
            mint_budget,
        )
        .expect_err("tight budget mint must trap OutOfGas");
        assert_eq!(err_mint, ErrorCode::OutOfGas);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());

        let mut host_redeem =
            NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err_redeem = execute_staged_redeem_u256(
            &slice.bytecode,
            &mut host_redeem,
            &mut port,
            ALICE_ADDR,
            REDEEM_SHARES,
            redeem_budget,
        )
        .expect_err("tight budget redeem must trap OutOfGas");
        assert_eq!(err_redeem, ErrorCode::OutOfGas);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 12: Asset-port failure on `mint` after VM succeeds (insufficient allowance & insufficient
    // balance) discards all buffered VM writes and logs and leaves `asset_port` unchanged.
    {
        let mut low_allow_port = port.clone();
        low_allow_port.set_allowance(ALICE_ADDR, VAULT_ADDR, U256::from_u64(100));
        let snap_port = low_allow_port.clone();
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host,
            &mut low_allow_port,
            ALICE_ADDR,
            MINT_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("insufficient allowance must fail and discard VM writes");
        assert_eq!(err, ErrorCode::HostError);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(low_allow_port, snap_port);
        assert!(kv.borrow().logs.is_empty());

        let mut broke_port = MemoryAssetPort::new(ASSET_DECIMALS);
        broke_port
            .mint(VAULT_ADDR, INITIAL_TOTAL_ASSETS)
            .expect("mint vault");
        broke_port
            .mint(ALICE_ADDR, U256::from_u64(100))
            .expect("mint tiny alice");
        broke_port.set_allowance(ALICE_ADDR, VAULT_ADDR, INITIAL_ALICE_ALLOWANCE);
        let broke_snap = broke_port.clone();
        let mut host2 = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err2 = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host2,
            &mut broke_port,
            ALICE_ADDR,
            MINT_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("insufficient caller asset balance must fail and discard VM writes");
        assert_eq!(err2, ErrorCode::HostError);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(broke_port, broke_snap);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 13: Asset-port failure on `redeem` after VM succeeds (illiquid vault) discards all
    // buffered VM writes and logs and leaves `asset_port` unchanged.
    {
        let mut dry_port = MemoryAssetPort::new(ASSET_DECIMALS);
        dry_port
            .mint(VAULT_ADDR, u256_from_be_limbs([0, 0, 0, 100]))
            .expect("mint tiny vault balance");
        let dry_snap = dry_port.clone();

        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_redeem_u256(
            &slice.bytecode,
            &mut host,
            &mut dry_port,
            ALICE_ADDR,
            REDEEM_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("illiquid vault redeem transfer must fail and discard VM writes");
        assert_eq!(err, ErrorCode::HostError);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(dry_port, dry_snap);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 14: Storage commit failure (`StorageFault`) on `mint` after both VM and
    // `MemoryAssetPort::transfer_from` succeed rolls back storage AND asset port
    // (including finite allowance) atomically with no logs flushed.
    {
        kv.borrow_mut().fail_storage_writes = true;
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_mint_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            MINT_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("storage commit failure on mint must roll back asset port");
        kv.borrow_mut().fail_storage_writes = false;
        assert_eq!(err, ErrorCode::StorageFault);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 15: Storage commit failure (`StorageFault`) on `redeem` after both VM and
    // `MemoryAssetPort::transfer` succeed rolls back storage AND asset port atomically.
    {
        kv.borrow_mut().fail_storage_writes = true;
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_redeem_u256(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            REDEEM_SHARES,
            VM_GAS_BUDGET,
        )
        .expect_err("storage commit failure on redeem must roll back asset port");
        kv.borrow_mut().fail_storage_writes = false;
        assert_eq!(err, ErrorCode::StorageFault);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }
}

#[test]
fn u256_checked_arith_and_muldiv256_helpers_handle_boundaries_and_trap() {
    // Minimal lowered MIR program exposing:
    //  - entry 0 (`a_add_entry`): 64-byte `(a || b)` -> `h_u256_add_checked(a, b)`
    //  - entry 1 (`b_sub_entry`): 64-byte `(a || b)` -> `h_u256_sub_checked(a, b)`
    //  - entry 2 (`c_muldiv_down_entry`): 96-byte `(a || y || d)` -> `h_muldiv256(..., round_up = 0)`
    //  - entry 3 (`d_muldiv_up_entry`):   96-byte `(a || y || d)` -> `h_muldiv256(..., round_up = 1)`
    let build_pair_arith_entry = |id: u64, name: &str, helper_id: u64| -> Function {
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
                        Statement::Call(
                            10,
                            FunctionRef::Function(helper_id, Vec::new()),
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
        body.extend(pack_fixed_descriptor_stmts(0, 32, 11, 12));

        Function {
            id,
            name: name.to_string(),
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
                Ty::RawPointer,      // 4: ws_in (2 x U256Slot)
                Ty::RawPointer,      // 5: ws_out (U256Slot)
                Ty::RawPointer,      // 6: raw_a
                Ty::RawPointer,      // 7: raw_b
                Ty::RawPointer,      // 8: nat_a
                Ty::RawPointer,      // 9: nat_b
                Ty::Unit,            // 10: unit_tmp
                Ty::Int(IntTy::U64), // 11: ptr64
                Ty::Int(IntTy::U64), // 12: return descriptor
            ],
            entry: Entry::Start,
            body,
        }
    };

    let build_muldiv_entry = |id: u64, name: &str, round_up: u64| -> Function {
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
                        Statement::Call(
                            12,
                            FunctionRef::Function(ID_FN_MULDIV256, Vec::new()),
                            vec![
                                Operand::Copy(9),
                                Operand::Copy(10),
                                Operand::Copy(11),
                                Operand::Copy(5),
                                Operand::Constant(Ty::Int(IntTy::U32), round_up),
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
        body.extend(pack_fixed_descriptor_stmts(0, 32, 13, 14));

        Function {
            id,
            name: name.to_string(),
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
            body,
        }
    };

    let program = MirProgram {
        functions: vec![
            build_pair_arith_entry(1, "a_add_entry", ID_FN_U256_ADD_CHECKED),
            build_pair_arith_entry(2, "b_sub_entry", ID_FN_U256_SUB_CHECKED),
            build_muldiv_entry(3, "c_muldiv_down_entry", 0),
            build_muldiv_entry(4, "d_muldiv_up_entry", 1),
            build_u256_add_checked_helper(),
            build_u256_sub_checked_helper(),
            build_muldiv256_helper(),
            build_swap_u256_helper(),
        ],
        declarations: shared_u256_type_decls(),
        roots: vec![1, 2, 3, 4],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let lowered = lower(&program).expect("u256 arith/muldiv helper probe lowers directly");
    let bytecode = lowered.encode();
    vm_interp::validate_bytecode(&bytecode).expect("valid helper probe rvm");

    let pack_64 = |a: U256, b: U256| -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..32].copy_from_slice(&a.to_be_bytes());
        buf[32..64].copy_from_slice(&b.to_be_bytes());
        buf
    };
    let pack_96 = |a: U256, y: U256, d: U256| -> [u8; 96] {
        let mut buf = [0u8; 96];
        buf[0..32].copy_from_slice(&a.to_be_bytes());
        buf[32..64].copy_from_slice(&y.to_be_bytes());
        buf[64..96].copy_from_slice(&d.to_be_bytes());
        buf
    };

    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut host = NearHost::new(TestNearBackend::new(kv.clone()), [0x88; 32], false);

    // 256-bit checked addition: multi-limb carry propagation across all 4 limbs.
    let (sum, _, _) = run_vm_u256_entry(
        &bytecode,
        &mut host,
        0,
        &pack_64(
            u256_from_be_limbs([0, u64::MAX, u64::MAX, u64::MAX]),
            U256::ONE,
        ),
        VM_GAS_BUDGET,
    )
    .expect("carry propagation across all limbs succeeds");
    assert_eq!(sum, u256_from_be_limbs([1, 0, 0, 0]));

    // 256-bit checked addition overflow -> ErrorCode::Overflow (207).
    let add_ovf_err = run_vm_u256_entry(
        &bytecode,
        &mut host,
        0,
        &pack_64(U256::MAX, U256::ONE),
        VM_GAS_BUDGET,
    )
    .expect_err("U256::MAX + 1 must trap Overflow");
    assert_eq!(add_ovf_err, ErrorCode::Overflow);

    // 256-bit checked subtraction: multi-limb borrow propagation across all 4 limbs.
    let (diff, _, _) = run_vm_u256_entry(
        &bytecode,
        &mut host,
        1,
        &pack_64(u256_from_be_limbs([1, 0, 0, 0]), U256::ONE),
        VM_GAS_BUDGET,
    )
    .expect("borrow propagation across all limbs succeeds");
    assert_eq!(diff, u256_from_be_limbs([0, u64::MAX, u64::MAX, u64::MAX]));

    // 256-bit checked subtraction underflow: 0 - 1 and multi-limb underflow -> UserAbort (204).
    let sub_unf_0 = run_vm_u256_entry(
        &bytecode,
        &mut host,
        1,
        &pack_64(U256::ZERO, U256::ONE),
        VM_GAS_BUDGET,
    )
    .expect_err("0 - 1 must abort UserAbort");
    assert_eq!(sub_unf_0, ErrorCode::UserAbort);

    let sub_unf_multi = run_vm_u256_entry(
        &bytecode,
        &mut host,
        1,
        &pack_64(
            u256_from_be_limbs([0, 0, 1, 0]),
            u256_from_be_limbs([0, 0, 1, 1]),
        ),
        VM_GAS_BUDGET,
    )
    .expect_err("multi-limb borrow underflow must abort UserAbort");
    assert_eq!(sub_unf_multi, ErrorCode::UserAbort);

    // MULDIV256 floor (entry 2) vs ceil (entry 3) + status 1 (div0) + status 2 (overflow).
    let (q_floor, _, _) = run_vm_u256_entry(
        &bytecode,
        &mut host,
        2,
        &pack_96(U256::from_u64(7), U256::from_u64(5), U256::from_u64(3)),
        VM_GAS_BUDGET,
    )
    .expect("floor(35 / 3) succeeds");
    assert_eq!(q_floor, U256::from_u64(11));

    let (q_ceil, _, _) = run_vm_u256_entry(
        &bytecode,
        &mut host,
        3,
        &pack_96(U256::from_u64(7), U256::from_u64(5), U256::from_u64(3)),
        VM_GAS_BUDGET,
    )
    .expect("ceil(35 / 3) succeeds");
    assert_eq!(q_ceil, U256::from_u64(12));

    let (q_max, _, _) = run_vm_u256_entry(
        &bytecode,
        &mut host,
        3,
        &pack_96(U256::MAX, U256::MAX, U256::MAX),
        VM_GAS_BUDGET,
    )
    .expect("MAX * MAX / MAX succeeds");
    assert_eq!(q_max, U256::MAX);

    let err_div0 = run_vm_u256_entry(
        &bytecode,
        &mut host,
        2,
        &pack_96(U256::from_u64(7), U256::from_u64(9), U256::ZERO),
        VM_GAS_BUDGET,
    )
    .expect_err("status 1 div-by-zero must abort");
    assert_eq!(err_div0, ErrorCode::UserAbort);

    let err_ovf = run_vm_u256_entry(
        &bytecode,
        &mut host,
        3,
        &pack_96(U256::MAX, U256::from_u64(2), U256::ONE),
        VM_GAS_BUDGET,
    )
    .expect_err("status 2 overflow must abort");
    assert_eq!(err_ovf, ErrorCode::UserAbort);

    assert_eq!(kv.borrow().muldiv_calls, 5);
}

#[path = "support/morpho_install.rs"]
mod morpho_install;

pub(crate) fn fixture() -> (Vec<u8>, usize) {
    (build_lowered_morpho_mint_redeem_slice().bytecode, 3)
}

#[test]
fn independent_state_install_and_reload() {
    let (code, exports) = fixture();
    let manifest = morpho_install::manifest_for(&code, exports)
        .encode()
        .unwrap();
    morpho_install::round_trip(&code, &manifest, exports);
}
