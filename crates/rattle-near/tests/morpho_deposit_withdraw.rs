//! Lowered Morpho Vault V2 bounded `u64` deposit/withdraw integration test.
//!
//! Constructs a deterministic MIR program (`rattle_mir_lower::mir`) implementing
//! a bounded `u64` slice of `rattle-morpho-v2`'s ERC-4626 deposit and withdraw
//! accounting over the reference module's exact storage keys and 32-byte
//! big-endian `U256` value layout:
//! - `fees::total_assets` (`scalar_key("fees", "total_assets")`)
//! - `share_token::total_supply` (`scalar_key("share_token", "total_supply")`)
//! - `share_token::balance_of` (`map_key("share_token", "balance_of", &ALICE)`)
//! - `erc4626::virtual_shares` (`scalar_key("erc4626", "virtual_shares")`)
//!
//! Lowers via `rattle_mir_lower::lower`, validates the encoded `.rvm` container
//! with `vm_interp::validate_bytecode`, executes through
//! `vm_interp::Interpreter::new_with_entry` / `run` against `NearHost` + an
//! in-memory deterministic `NearHostBackend`, verifies oracle parity against
//! `rattle_morpho_v2::erc4626::{deposit, withdraw}`, proves host
//! `MemoryAssetPort` + VM storage atomicity/rollback on failing VM paths, and
//! pins deterministic cold vs warm VM gas measurements.
//!
//! Note: this is a bounded `u64` executable slice (no accrual/adapters/gates/
//! full router lowering).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use rattle_mir_lower::lower;
use rattle_mir_lower::mir::{
    AbortKind, BinaryOp, Constant, Declaration, DeclarationKind, Entry, Function, FunctionRef,
    Generics, IntTy, Intrinsic, MirProgram, Mode, Operand, Place, Projection, Repr, Rvalue,
    Statement, Static, TargetProfile, Term, Ty, TypeDefinition, UnaryOp,
};
use rattle_morpho_v2::erc4626::{self, DepositRequestV1, VaultContextV1, WithdrawRequestV1};
use rattle_morpho_v2::fees;
use rattle_morpho_v2::gates::AllowAllPredicate;
use rattle_morpho_v2::mock_adapter::{MockAdapterPort, MockAdapterRegistry};
use rattle_morpho_v2::ports::{AssetPort, MemoryAssetPort};
use rattle_morpho_v2::share_token;
use rattle_morpho_v2::storage_codec::{map_key, scalar_key, MemoryStorage, VaultStorage};
use rattle_morpho_v2::types::Address;
use rattle_morpho_v2::u256::U256;
use rattle_near::abi_wire::canonical_bytecode_hash;
use rattle_near::near_host::{encode_log_frame, NearHost, NearHostBackend};
use rattle_near::storage_keys::guest_storage_key;
use vm_exec_core::ExitReason;
use vm_gas::{words32, GasSchedule};
use vm_interp::abi::HostCode;
use vm_interp::{Interpreter, RunError, DEFAULT_MEMORY_SIZE_BYTES_V1};
use vm_spec::bytecode::{ExportEntry, EXPORT_FLAG_VIEW_V1};
use vm_spec::limits::ResourceLimits;
use vm_spec::ErrorCode;
use vm_types::{AccountIdV1, Gas, ReadContextV1, READ_CONTEXT_VERSION_V1};

const ASSET_ADDR: Address = [0xAA; 20];
const VAULT_ADDR: Address = [0x10; 20];
const ALICE_ADDR: Address = [0x01; 20];
const BOB_ADDR: Address = [0x02; 20];

const ASSET_DECIMALS: u8 = 12; // virtual_shares = 10^(18 - 12) = 1_000_000
const INITIAL_NOW: u64 = 1_700_000_000;

const INITIAL_TOTAL_ASSETS: u64 = 12_345;
const INITIAL_ALICE_SHARES: u64 = 4_000_000_000;
const INITIAL_BOB_SHARES: u64 = 6_000_000_000;
const INITIAL_TOTAL_SUPPLY: u64 = INITIAL_ALICE_SHARES + INITIAL_BOB_SHARES;
const INITIAL_ALICE_ASSETS: u64 = 10_000;
const INITIAL_ALICE_ALLOWANCE: u64 = 5_000;

const DEPOSIT_ASSETS: u64 = 2_500;
const WITHDRAW_ASSETS: u64 = 1_000;

const VM_GAS_BUDGET: Gas = 2_000_000;

// Exact deterministic `gas-v1` measurements for this lowered `.rvm` container
// (including load-time `mem_init`, execution opcodes, memory overlay, 4 storage
// reads, 3 storage writes, and 1 16-byte `EMIT_LOG`).
const PINNED_WARMUP_VIEW_GAS: Gas = 169_072;
const PINNED_DEPOSIT_COLD_GAS: Gas = 322_005;
const PINNED_DEPOSIT_WARM_GAS: Gas = 225_193;
const PINNED_WITHDRAW_COLD_GAS: Gas = 322_223;
const PINNED_WITHDRAW_WARM_GAS: Gas = 225_411;
const PINNED_COLD_WARM_DELTA_GAS: Gas = 96_812;

const FN_DEPOSIT_IDX: u32 = 0;
const FN_WITHDRAW_IDX: u32 = 1;
const FN_WARMUP_VIEW_IDX: u32 = 2;

const SEL_DEPOSIT: u32 = 0x1001;
const SEL_WITHDRAW: u32 = 0x1002;
const SEL_WARMUP_VIEW: u32 = 0x1003;

const ID_FN_DEPOSIT: u64 = 1;
const ID_FN_WITHDRAW: u64 = 2;
const ID_FN_WARMUP_VIEW: u64 = 3;
const ID_FN_READ_U256: u64 = 10;
const ID_FN_WRITE_U256: u64 = 11;

const ID_TYPE_U256_SLOT: u64 = 100;
const ID_TYPE_EVENT_PAIR: u64 = 101;
const ID_TYPE_KEY_ASSETS: u64 = 110;
const ID_TYPE_KEY_SUPPLY: u64 = 111;
const ID_TYPE_KEY_USER: u64 = 112;
const ID_TYPE_KEY_VSHARES: u64 = 113;

const ID_STATIC_KEY_ASSETS: u64 = 210;
const ID_STATIC_KEY_SUPPLY: u64 = 211;
const ID_STATIC_KEY_USER: u64 = 212;
const ID_STATIC_KEY_VSHARES: u64 = 213;

#[derive(Default, Clone, PartialEq, Eq, Debug)]
struct KvState {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    logs: Vec<Vec<u8>>,
    returned: Option<Vec<u8>>,
    failure: Option<Vec<u8>>,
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
        self.kv
            .borrow_mut()
            .entries
            .insert(key.to_vec(), value.to_vec());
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
/// implementing `rattle_morpho_v2::storage_codec::VaultStorage` so reference
/// getters and seeders read/write the exact same keys as VM `STORAGE_*` syscalls.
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

fn slot_place(ptr_local: u32, field: u32) -> Place {
    Place {
        pointer: Operand::Copy(ptr_local),
        ty: Ty::Term(0),
        projections: vec![Projection::Field(0, field)],
    }
}

fn build_read_u256_helper() -> Function {
    // fn h_read_u256_u64(key_ptr: RawPointer, key_len: u32) -> u64
    let body = vec![Statement::WithStorage(
        2,
        Ty::Term(0),
        vec![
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
            // Absent key => 0 (matches storage_codec::get_bytes32).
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
                vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U64), 0))],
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
            Statement::Assign(6, Rvalue::Load(slot_place(2, 0))),
            Statement::Assign(7, Rvalue::Load(slot_place(2, 1))),
            Statement::Assign(8, Rvalue::Load(slot_place(2, 2))),
            Statement::Assign(9, Rvalue::Load(slot_place(2, 3))),
            // Enforce bounded u64 slice: upper 192 bits must be zero.
            Statement::Assign(
                10,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(6),
                    Operand::Copy(7),
                ),
            ),
            Statement::Assign(
                11,
                Rvalue::Binary(
                    BinaryOp::BitOr,
                    Ty::Int(IntTy::U64),
                    Operand::Copy(10),
                    Operand::Copy(8),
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
            // Convert big-endian low 8 bytes to native little-endian u64.
            Statement::Assign(
                13,
                Rvalue::Unary(UnaryOp::SwapBytes, Ty::Int(IntTy::U64), Operand::Copy(9)),
            ),
            Statement::Return(Operand::Copy(13)),
        ],
    )];

    Function {
        id: ID_FN_READ_U256,
        name: "h_read_u256_u64".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::RawPointer,      // 2: buf_ptr
            Ty::Int(IntTy::U64), // 3: read_desc
            Ty::Bool,            // 4: is_absent
            Ty::Bool,            // 5: len_mismatch
            Ty::Int(IntTy::U64), // 6: w0
            Ty::Int(IntTy::U64), // 7: w1
            Ty::Int(IntTy::U64), // 8: w2
            Ty::Int(IntTy::U64), // 9: w3 (big-endian low word)
            Ty::Int(IntTy::U64), // 10: w0 | w1
            Ty::Int(IntTy::U64), // 11: w0 | w1 | w2
            Ty::Bool,            // 12: hi_nonzero
            Ty::Int(IntTy::U64), // 13: decoded u64
        ],
        entry: Entry::Start,
        body,
    }
}

fn build_write_u256_helper() -> Function {
    // fn h_write_u256_u64(key_ptr: RawPointer, key_len: u32, value: u64) -> ()
    let body = vec![
        Statement::WithStorage(
            3,
            Ty::Term(0),
            vec![
                Statement::Store(slot_place(3, 0), Operand::Constant(Ty::Int(IntTy::U64), 0)),
                Statement::Store(slot_place(3, 1), Operand::Constant(Ty::Int(IntTy::U64), 0)),
                Statement::Store(slot_place(3, 2), Operand::Constant(Ty::Int(IntTy::U64), 0)),
                Statement::Assign(
                    4,
                    Rvalue::Unary(UnaryOp::SwapBytes, Ty::Int(IntTy::U64), Operand::Copy(2)),
                ),
                Statement::Store(slot_place(3, 3), Operand::Copy(4)),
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
        name: "h_write_u256_u64".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_U256_SLOT, Vec::new())],
        },
        parameters: vec![Ty::RawPointer, Ty::Int(IntTy::U32), Ty::Int(IntTy::U64)],
        result: Ty::Unit,
        variables: vec![
            Ty::RawPointer,      // 3: buf_ptr
            Ty::Int(IntTy::U64), // 4: be_word
            Ty::Int(IntTy::U64), // 5: write syscall status
        ],
        entry: Entry::Start,
        body,
    }
}

fn read_state_prefix_stmts(
    assets_key_len: u64,
    supply_key_len: u64,
    user_key_len: u64,
    vshares_key_len: u64,
) -> Vec<Statement> {
    vec![
        Statement::Assign(2, Rvalue::StaticPointer(ID_STATIC_KEY_ASSETS)),
        Statement::Assign(3, Rvalue::StaticPointer(ID_STATIC_KEY_SUPPLY)),
        Statement::Assign(4, Rvalue::StaticPointer(ID_STATIC_KEY_USER)),
        Statement::Assign(5, Rvalue::StaticPointer(ID_STATIC_KEY_VSHARES)),
        Statement::Call(
            6,
            FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
            vec![
                Operand::Copy(2),
                Operand::Constant(Ty::Int(IntTy::U32), assets_key_len),
            ],
        ),
        Statement::Call(
            7,
            FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
            vec![
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U32), supply_key_len),
            ],
        ),
        Statement::Call(
            8,
            FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), user_key_len),
            ],
        ),
        Statement::Call(
            9,
            FunctionRef::Function(ID_FN_READ_U256, Vec::new()),
            vec![
                Operand::Copy(5),
                Operand::Constant(Ty::Int(IntTy::U32), vshares_key_len),
            ],
        ),
    ]
}

fn build_deposit_fn(
    assets_key_len: u64,
    supply_key_len: u64,
    user_key_len: u64,
    vshares_key_len: u64,
) -> Function {
    // fn a_deposit(assets: u64, _reserved: u64) -> u64 (minted_shares)
    // Morpho Vault V2 formula:
    //   shares = floor(assets * (total_supply + virtual_shares) / (total_assets + 1))
    let mut body = read_state_prefix_stmts(
        assets_key_len,
        supply_key_len,
        user_key_len,
        vshares_key_len,
    );
    body.extend(vec![
        // total_shares = total_supply + virtual_shares
        Statement::Assign(
            10,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(7),
                Operand::Copy(9),
            ),
        ),
        // denom = total_assets + 1
        Statement::Assign(
            11,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U64), 1),
            ),
        ),
        // numerator = assets * total_shares
        Statement::Assign(
            12,
            Rvalue::Binary(
                BinaryOp::Mul(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(0),
                Operand::Copy(10),
            ),
        ),
        // minted_shares = floor(numerator / denom)
        Statement::Assign(
            13,
            Rvalue::Binary(
                BinaryOp::Div(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(12),
                Operand::Copy(11),
            ),
        ),
        // Updated state
        Statement::Assign(
            14,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Copy(0),
            ),
        ),
        Statement::Assign(
            15,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(7),
                Operand::Copy(13),
            ),
        ),
        Statement::Assign(
            16,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(8),
                Operand::Copy(13),
            ),
        ),
        // Persist updated slots
        Statement::Call(
            17,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(2),
                Operand::Constant(Ty::Int(IntTy::U32), assets_key_len),
                Operand::Copy(14),
            ],
        ),
        Statement::Call(
            17,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U32), supply_key_len),
                Operand::Copy(15),
            ],
        ),
        Statement::Call(
            17,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), user_key_len),
                Operand::Copy(16),
            ],
        ),
        // Emit deterministic 16-byte [assets_le, minted_shares_le] event.
        Statement::WithStorage(
            18,
            Ty::Term(0),
            vec![
                Statement::Store(slot_place(18, 0), Operand::Copy(0)),
                Statement::Store(slot_place(18, 1), Operand::Copy(13)),
                Statement::Assign(
                    19,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"report".to_vec()),
                        vec![
                            Operand::Copy(18),
                            Operand::Constant(Ty::Int(IntTy::U32), 16),
                        ],
                    ),
                ),
            ],
        ),
        Statement::Return(Operand::Copy(13)),
    ]);

    Function {
        id: ID_FN_DEPOSIT,
        name: "a_deposit".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_EVENT_PAIR, Vec::new())],
        },
        parameters: vec![Ty::Int(IntTy::U64), Ty::Int(IntTy::U64)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::RawPointer,      // 2: k_assets
            Ty::RawPointer,      // 3: k_supply
            Ty::RawPointer,      // 4: k_user
            Ty::RawPointer,      // 5: k_vshares
            Ty::Int(IntTy::U64), // 6: total_assets
            Ty::Int(IntTy::U64), // 7: total_supply
            Ty::Int(IntTy::U64), // 8: user_shares
            Ty::Int(IntTy::U64), // 9: virtual_shares
            Ty::Int(IntTy::U64), // 10: total_shares
            Ty::Int(IntTy::U64), // 11: denom
            Ty::Int(IntTy::U64), // 12: numerator
            Ty::Int(IntTy::U64), // 13: minted_shares
            Ty::Int(IntTy::U64), // 14: new_total_assets
            Ty::Int(IntTy::U64), // 15: new_total_supply
            Ty::Int(IntTy::U64), // 16: new_user_shares
            Ty::Unit,            // 17: write helper unit
            Ty::RawPointer,      // 18: event buf
            Ty::Int(IntTy::U64), // 19: report result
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
    // fn b_withdraw(assets: u64, _reserved: u64) -> u64 (burned_shares)
    // Morpho Vault V2 formula:
    //   burned_shares = ceil(assets * (total_supply + virtual_shares) / (total_assets + 1))
    let mut body = read_state_prefix_stmts(
        assets_key_len,
        supply_key_len,
        user_key_len,
        vshares_key_len,
    );
    body.extend(vec![
        // total_shares = total_supply + virtual_shares
        Statement::Assign(
            10,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(7),
                Operand::Copy(9),
            ),
        ),
        // denom = total_assets + 1
        Statement::Assign(
            11,
            Rvalue::Binary(
                BinaryOp::Add(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Constant(Ty::Int(IntTy::U64), 1),
            ),
        ),
        // numerator = assets * total_shares
        Statement::Assign(
            12,
            Rvalue::Binary(
                BinaryOp::Mul(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(0),
                Operand::Copy(10),
            ),
        ),
        // burned_shares = if numerator == 0 { 0 } else { (numerator - 1) / denom + 1 }
        Statement::Assign(
            13,
            Rvalue::Binary(
                BinaryOp::Eq,
                Ty::Int(IntTy::U64),
                Operand::Copy(12),
                Operand::Constant(Ty::Int(IntTy::U64), 0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(13),
            vec![Statement::Assign(
                16,
                Rvalue::Operand(Operand::Constant(Ty::Int(IntTy::U64), 0)),
            )],
            vec![
                Statement::Assign(
                    14,
                    Rvalue::Binary(
                        BinaryOp::Sub(Mode::Strict),
                        Ty::Int(IntTy::U64),
                        Operand::Copy(12),
                        Operand::Constant(Ty::Int(IntTy::U64), 1),
                    ),
                ),
                Statement::Assign(
                    15,
                    Rvalue::Binary(
                        BinaryOp::Div(Mode::Strict),
                        Ty::Int(IntTy::U64),
                        Operand::Copy(14),
                        Operand::Copy(11),
                    ),
                ),
                Statement::Assign(
                    16,
                    Rvalue::Binary(
                        BinaryOp::Add(Mode::Strict),
                        Ty::Int(IntTy::U64),
                        Operand::Copy(15),
                        Operand::Constant(Ty::Int(IntTy::U64), 1),
                    ),
                ),
            ],
        ),
        // Solvency and user share balance guards before any state write.
        Statement::Assign(
            17,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(8),
                Operand::Copy(16),
            ),
        ),
        Statement::Cond(
            Operand::Copy(17),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        Statement::Assign(
            18,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(7),
                Operand::Copy(16),
            ),
        ),
        Statement::Cond(
            Operand::Copy(18),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        Statement::Assign(
            19,
            Rvalue::Binary(
                BinaryOp::Lt,
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Copy(0),
            ),
        ),
        Statement::Cond(
            Operand::Copy(19),
            vec![Statement::Abort(AbortKind::UserAbort)],
            Vec::new(),
        ),
        // Updated state
        Statement::Assign(
            20,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(6),
                Operand::Copy(0),
            ),
        ),
        Statement::Assign(
            21,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(7),
                Operand::Copy(16),
            ),
        ),
        Statement::Assign(
            22,
            Rvalue::Binary(
                BinaryOp::Sub(Mode::Strict),
                Ty::Int(IntTy::U64),
                Operand::Copy(8),
                Operand::Copy(16),
            ),
        ),
        // Persist updated slots
        Statement::Call(
            23,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(2),
                Operand::Constant(Ty::Int(IntTy::U32), assets_key_len),
                Operand::Copy(20),
            ],
        ),
        Statement::Call(
            23,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(3),
                Operand::Constant(Ty::Int(IntTy::U32), supply_key_len),
                Operand::Copy(21),
            ],
        ),
        Statement::Call(
            23,
            FunctionRef::Function(ID_FN_WRITE_U256, Vec::new()),
            vec![
                Operand::Copy(4),
                Operand::Constant(Ty::Int(IntTy::U32), user_key_len),
                Operand::Copy(22),
            ],
        ),
        // Emit deterministic 16-byte [assets_le, burned_shares_le] event.
        Statement::WithStorage(
            24,
            Ty::Term(0),
            vec![
                Statement::Store(slot_place(24, 0), Operand::Copy(0)),
                Statement::Store(slot_place(24, 1), Operand::Copy(16)),
                Statement::Assign(
                    25,
                    Rvalue::Intrinsic(
                        Intrinsic::SystemCall(b"report".to_vec()),
                        vec![
                            Operand::Copy(24),
                            Operand::Constant(Ty::Int(IntTy::U32), 16),
                        ],
                    ),
                ),
            ],
        ),
        Statement::Return(Operand::Copy(16)),
    ]);

    Function {
        id: ID_FN_WITHDRAW,
        name: "b_withdraw".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: vec![Term::Named(ID_TYPE_EVENT_PAIR, Vec::new())],
        },
        parameters: vec![Ty::Int(IntTy::U64), Ty::Int(IntTy::U64)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::RawPointer,      // 2: k_assets
            Ty::RawPointer,      // 3: k_supply
            Ty::RawPointer,      // 4: k_user
            Ty::RawPointer,      // 5: k_vshares
            Ty::Int(IntTy::U64), // 6: total_assets
            Ty::Int(IntTy::U64), // 7: total_supply
            Ty::Int(IntTy::U64), // 8: user_shares
            Ty::Int(IntTy::U64), // 9: virtual_shares
            Ty::Int(IntTy::U64), // 10: total_shares
            Ty::Int(IntTy::U64), // 11: denom
            Ty::Int(IntTy::U64), // 12: numerator
            Ty::Bool,            // 13: num_is_zero
            Ty::Int(IntTy::U64), // 14: numerator - 1
            Ty::Int(IntTy::U64), // 15: (numerator - 1) / denom
            Ty::Int(IntTy::U64), // 16: burned_shares
            Ty::Bool,            // 17: user_shares < burned_shares
            Ty::Bool,            // 18: total_supply < burned_shares
            Ty::Bool,            // 19: total_assets < assets
            Ty::Int(IntTy::U64), // 20: new_total_assets
            Ty::Int(IntTy::U64), // 21: new_total_supply
            Ty::Int(IntTy::U64), // 22: new_user_shares
            Ty::Unit,            // 23: write helper unit
            Ty::RawPointer,      // 24: event buf
            Ty::Int(IntTy::U64), // 25: report result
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
    // fn c_warmup_view(_a: u64, _b: u64) -> u64 (reads all 4 Morpho storage keys without mutating)
    let mut body = read_state_prefix_stmts(
        assets_key_len,
        supply_key_len,
        user_key_len,
        vshares_key_len,
    );
    body.push(Statement::Return(Operand::Copy(6)));

    Function {
        id: ID_FN_WARMUP_VIEW,
        name: "c_warmup_view".to_string(),
        generics: Generics {
            parameter_count: 0,
            terms: Vec::new(),
        },
        parameters: vec![Ty::Int(IntTy::U64), Ty::Int(IntTy::U64)],
        result: Ty::Int(IntTy::U64),
        variables: vec![
            Ty::RawPointer,      // 2: k_assets
            Ty::RawPointer,      // 3: k_supply
            Ty::RawPointer,      // 4: k_user
            Ty::RawPointer,      // 5: k_vshares
            Ty::Int(IntTy::U64), // 6: total_assets
            Ty::Int(IntTy::U64), // 7: total_supply
            Ty::Int(IntTy::U64), // 8: user_shares
            Ty::Int(IntTy::U64), // 9: virtual_shares
        ],
        entry: Entry::Start,
        body,
    }
}

struct LoweredMorphoSlice {
    bytecode: Vec<u8>,
    program_id: [u8; 32],
    function_count: usize,
    code_bytes: usize,
    static_count: usize,
    key_lengths: [usize; 4],
}

fn build_lowered_morpho_slice() -> LoweredMorphoSlice {
    let k_assets = scalar_key(fees::MODULE, "total_assets");
    let k_supply = scalar_key(share_token::MODULE, "total_supply");
    let k_user = map_key(share_token::MODULE, "balance_of", &ALICE_ADDR);
    let k_vshares = scalar_key(erc4626::MODULE, "virtual_shares");

    let u256_slot_decl = Declaration {
        id: ID_TYPE_U256_SLOT,
        name: "U256Slot".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![
                Ty::Int(IntTy::U64),
                Ty::Int(IntTy::U64),
                Ty::Int(IntTy::U64),
                Ty::Int(IntTy::U64),
            ]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };
    let event_pair_decl = Declaration {
        id: ID_TYPE_EVENT_PAIR,
        name: "VaultEventPair".to_string(),
        kind: DeclarationKind::Type(TypeDefinition {
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            variants: vec![vec![Ty::Int(IntTy::U64), Ty::Int(IntTy::U64)]],
            repr: Repr::default(),
            hides_niche: false,
        }),
    };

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
            build_read_u256_helper(),
            build_write_u256_helper(),
        ],
        declarations: vec![
            u256_slot_decl,
            event_pair_decl,
            ty_k_assets,
            st_k_assets,
            ty_k_supply,
            st_k_supply,
            ty_k_user,
            st_k_user,
            ty_k_vshares,
            st_k_vshares,
        ],
        roots: vec![ID_FN_DEPOSIT, ID_FN_WITHDRAW, ID_FN_WARMUP_VIEW],
        target: TargetProfile::RATTLE_VM_V1,
    };

    let mut lowered = lower(&program).expect("Morpho deposit/withdraw MIR lowers cleanly");
    assert_eq!(lowered.image.functions.len(), 5);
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
        .expect("lowered .rvm container must pass vm_interp::validate_bytecode");
    assert_eq!(validated.exports().len(), 3);
    vm_interp::validate_bytecode_manifest_free(&bytecode)
        .expect("lowered .rvm container must pass manifest-free validation");
    let program_id = canonical_bytecode_hash(&bytecode).expect("canonical bytecode hash");

    LoweredMorphoSlice {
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

/// Seed both storage and asset port with identical Morpho Vault V2 pre-state.
fn seed_vault_state<S: VaultStorage>(storage: &mut S) -> MemoryAssetPort {
    let mut asset_port = MemoryAssetPort::new(ASSET_DECIMALS);
    erc4626::initialize(
        storage,
        &asset_port,
        ASSET_ADDR,
        "Morpho Bounded Vault",
        "mvBND",
        INITIAL_NOW,
    )
    .expect("initialize morpho vault");
    fees::set_total_assets(storage, U256::from_u64(INITIAL_TOTAL_ASSETS))
        .expect("seed total_assets");
    share_token::create_shares(storage, ALICE_ADDR, U256::from_u64(INITIAL_ALICE_SHARES))
        .expect("seed alice shares");
    share_token::create_shares(storage, BOB_ADDR, U256::from_u64(INITIAL_BOB_SHARES))
        .expect("seed bob shares");

    asset_port
        .mint(VAULT_ADDR, U256::from_u64(INITIAL_TOTAL_ASSETS))
        .expect("mint vault idle assets");
    asset_port
        .mint(ALICE_ADDR, U256::from_u64(INITIAL_ALICE_ASSETS))
        .expect("mint alice assets");
    asset_port.set_allowance(
        ALICE_ADDR,
        VAULT_ADDR,
        U256::from_u64(INITIAL_ALICE_ALLOWANCE),
    );
    asset_port
}

fn run_vm_entry(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    entry_fn: u32,
    arg0: u64,
    budget: Gas,
) -> Result<(u64, Gas), ErrorCode> {
    let mut interp = Interpreter::new_with_entry(
        bytecode,
        DEFAULT_MEMORY_SIZE_BYTES_V1,
        budget,
        entry_fn,
        &[],
    )
    .map_err(|err| err.code())?;
    interp.state.locals[0] = arg0;
    interp.state.locals[1] = 0;

    match interp.run(host, u64::MAX) {
        Ok(ExitReason::Return(ret)) => Ok((ret, interp.gas.consumed())),
        Err(RunError::Trap(vm_err)) => Err(vm_err.code()),
        Err(RunError::StepLimit) => Err(ErrorCode::OutOfGas),
    }
}

/// Execute deposit with staged `MemoryAssetPort::transfer_from` + rollback on
/// VM or storage-commit failure.
fn execute_staged_deposit(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    asset_port: &mut MemoryAssetPort,
    caller: Address,
    assets: u64,
    budget: Gas,
) -> Result<(u64, Gas), ErrorCode> {
    let asset_snapshot = asset_port.clone();
    if asset_port
        .transfer_from(VAULT_ADDR, caller, VAULT_ADDR, U256::from_u64(assets))
        .is_err()
    {
        *asset_port = asset_snapshot;
        return Err(ErrorCode::HostError);
    }

    match run_vm_entry(bytecode, host, FN_DEPOSIT_IDX, assets, budget) {
        Ok((minted_shares, gas_used)) => {
            let ret_bytes = minted_shares.to_le_bytes();
            let mut cs = host.take_change_set(&ret_bytes);
            if let Err(code) = host.commit_storage_changes(&mut cs) {
                *asset_port = asset_snapshot;
                host.finish_vm_failure(code);
                return Err(code);
            }
            host.finish_change_set(&cs);
            Ok((minted_shares, gas_used))
        }
        Err(code) => {
            *asset_port = asset_snapshot;
            host.finish_vm_failure(code);
            Err(code)
        }
    }
}

/// Execute withdraw: run VM first, apply `MemoryAssetPort::transfer` only after
/// VM success, and discard/rollback on any failure.
fn execute_staged_withdraw(
    bytecode: &[u8],
    host: &mut NearHost<TestNearBackend>,
    asset_port: &mut MemoryAssetPort,
    receiver: Address,
    assets: u64,
    budget: Gas,
) -> Result<(u64, Gas), ErrorCode> {
    match run_vm_entry(bytecode, host, FN_WITHDRAW_IDX, assets, budget) {
        Ok((burned_shares, gas_used)) => {
            let ret_bytes = burned_shares.to_le_bytes();
            let mut cs = host.take_change_set(&ret_bytes);
            let asset_snapshot = asset_port.clone();
            if asset_port
                .transfer(VAULT_ADDR, receiver, U256::from_u64(assets))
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
            Ok((burned_shares, gas_used))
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

fn encode_event_pair(assets: u64, shares: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(16);
    payload.extend_from_slice(&assets.to_le_bytes());
    payload.extend_from_slice(&shares.to_le_bytes());
    encode_log_frame(&[], &payload)
}

#[test]
fn lowered_morpho_deposit_withdraw_matches_reference_oracle_and_measures_cold_warm_gas() {
    let slice = build_lowered_morpho_slice();

    // 1. Run the independent reference oracle (`rattle-morpho-v2::erc4626`).
    let mut ref_storage = MemoryStorage::new();
    let mut ref_asset = seed_vault_state(&mut ref_storage);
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
            assets: U256::from_u64(DEPOSIT_ASSETS),
        },
    )
    .expect("reference deposit")
    .checked_to_u64()
    .expect("minted shares fit u64");
    erc4626::clear_first_total_assets(&mut ref_storage);

    let ref_after_deposit_assets = fees::total_assets(&ref_storage)
        .checked_to_u64()
        .expect("u64");
    let ref_after_deposit_supply = share_token::total_supply(&ref_storage)
        .checked_to_u64()
        .expect("u64");
    let ref_after_deposit_alice = share_token::balance_of(&ref_storage, ALICE_ADDR)
        .checked_to_u64()
        .expect("u64");
    assert_eq!(expected_minted_shares, 2_025_149_846);
    assert_eq!(
        ref_after_deposit_assets,
        INITIAL_TOTAL_ASSETS + DEPOSIT_ASSETS
    );
    assert_eq!(
        ref_after_deposit_supply,
        INITIAL_TOTAL_SUPPLY + expected_minted_shares
    );
    assert_eq!(
        ref_after_deposit_alice,
        INITIAL_ALICE_SHARES + expected_minted_shares
    );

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
            assets: U256::from_u64(WITHDRAW_ASSETS),
        },
    )
    .expect("reference withdraw")
    .checked_to_u64()
    .expect("burned shares fit u64");
    erc4626::clear_first_total_assets(&mut ref_storage);

    let ref_after_withdraw_assets = fees::total_assets(&ref_storage)
        .checked_to_u64()
        .expect("u64");
    let ref_after_withdraw_supply = share_token::total_supply(&ref_storage)
        .checked_to_u64()
        .expect("u64");
    let ref_after_withdraw_alice = share_token::balance_of(&ref_storage, ALICE_ADDR)
        .checked_to_u64()
        .expect("u64");
    // Floor would be 810_059_938 (rem 6_452); ceiling rounding in previewWithdraw yields +1.
    assert_eq!(expected_burned_shares, 810_059_939);
    assert_eq!(
        ref_after_withdraw_assets,
        ref_after_deposit_assets - WITHDRAW_ASSETS
    );
    assert_eq!(
        ref_after_withdraw_supply,
        ref_after_deposit_supply - expected_burned_shares
    );
    assert_eq!(
        ref_after_withdraw_alice,
        ref_after_deposit_alice - expected_burned_shares
    );

    // 2. COLD deposit (fresh NearHost / empty warm_keys against seeded pre-state).
    let cold_dep_kv = Rc::new(RefCell::new(KvState::default()));
    let mut cold_dep_view = NamespacedKvView::new(cold_dep_kv.clone(), slice.program_id);
    let mut cold_dep_port = seed_vault_state(&mut cold_dep_view);
    let pre_deposit_entries = cold_dep_kv.borrow().entries.clone();
    let pre_deposit_port = cold_dep_port.clone();
    let mut cold_dep_host = NearHost::new(
        TestNearBackend::new(cold_dep_kv.clone()),
        slice.program_id,
        false,
    );

    let (vm_minted_cold, cold_deposit_gas) = execute_staged_deposit(
        &slice.bytecode,
        &mut cold_dep_host,
        &mut cold_dep_port,
        ALICE_ADDR,
        DEPOSIT_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("cold deposit succeeds");
    assert_eq!(vm_minted_cold, expected_minted_shares);
    assert_ne!(cold_dep_kv.borrow().entries, pre_deposit_entries);
    assert_ne!(cold_dep_port, pre_deposit_port);
    assert_eq!(
        fees::total_assets(&cold_dep_view),
        U256::from_u64(ref_after_deposit_assets)
    );
    assert_eq!(
        share_token::total_supply(&cold_dep_view),
        U256::from_u64(ref_after_deposit_supply)
    );
    assert_eq!(
        share_token::balance_of(&cold_dep_view, ALICE_ADDR),
        U256::from_u64(ref_after_deposit_alice)
    );
    assert_eq!(
        cold_dep_port.raw_balance(ALICE_ADDR),
        U256::from_u64(INITIAL_ALICE_ASSETS - DEPOSIT_ASSETS)
    );
    assert_eq!(
        cold_dep_port.raw_balance(VAULT_ADDR),
        U256::from_u64(ref_after_deposit_assets)
    );
    assert_eq!(
        cold_dep_port.allowance(ALICE_ADDR, VAULT_ADDR),
        U256::from_u64(INITIAL_ALICE_ALLOWANCE - DEPOSIT_ASSETS)
    );
    assert_eq!(
        cold_dep_kv.borrow().logs,
        vec![encode_event_pair(DEPOSIT_ASSETS, expected_minted_shares)]
    );

    // 3. WARM deposit (same pre-state, warmed via `c_warmup_view` on the same NearHost).
    let warm_dep_kv = Rc::new(RefCell::new(KvState::default()));
    let mut warm_dep_view = NamespacedKvView::new(warm_dep_kv.clone(), slice.program_id);
    let mut warm_dep_port = seed_vault_state(&mut warm_dep_view);
    let mut warm_dep_host = NearHost::new(
        TestNearBackend::new(warm_dep_kv.clone()),
        slice.program_id,
        false,
    );
    let (warmed_assets, warmup_gas) = run_vm_entry(
        &slice.bytecode,
        &mut warm_dep_host,
        FN_WARMUP_VIEW_IDX,
        0,
        VM_GAS_BUDGET,
    )
    .expect("warmup view succeeds");
    assert_eq!(warmed_assets, INITIAL_TOTAL_ASSETS);
    let (vm_minted_warm, warm_deposit_gas) = execute_staged_deposit(
        &slice.bytecode,
        &mut warm_dep_host,
        &mut warm_dep_port,
        ALICE_ADDR,
        DEPOSIT_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("warm deposit succeeds");
    assert_eq!(vm_minted_warm, expected_minted_shares);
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

    let (vm_burned_cold, cold_withdraw_gas) = execute_staged_withdraw(
        &slice.bytecode,
        &mut cold_wd_host,
        &mut cold_wd_port,
        ALICE_ADDR,
        WITHDRAW_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("cold withdraw succeeds");
    assert_eq!(vm_burned_cold, expected_burned_shares);
    assert_ne!(cold_wd_kv.borrow().entries, post_deposit_entries);
    assert_ne!(cold_wd_port, cold_dep_port);
    assert_eq!(
        fees::total_assets(&cold_wd_view),
        U256::from_u64(ref_after_withdraw_assets)
    );
    assert_eq!(
        share_token::total_supply(&cold_wd_view),
        U256::from_u64(ref_after_withdraw_supply)
    );
    assert_eq!(
        share_token::balance_of(&cold_wd_view, ALICE_ADDR),
        U256::from_u64(ref_after_withdraw_alice)
    );
    assert_eq!(cold_wd_port, ref_asset);
    assert_eq!(
        cold_wd_kv.borrow().logs,
        vec![encode_event_pair(WITHDRAW_ASSETS, expected_burned_shares)]
    );

    // 5. WARM withdraw: both back-to-back on the already-warmed deposit host
    // and on a separate host warmed via `c_warmup_view` yield identical gas.
    let (vm_burned_warm, warm_withdraw_gas) = execute_staged_withdraw(
        &slice.bytecode,
        &mut warm_dep_host,
        &mut warm_dep_port,
        ALICE_ADDR,
        WITHDRAW_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("warm withdraw succeeds");
    assert_eq!(vm_burned_warm, expected_burned_shares);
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
    let (warmed_post_dep_assets, warmup_gas_2) = run_vm_entry(
        &slice.bytecode,
        &mut warm_wd_view_host,
        FN_WARMUP_VIEW_IDX,
        0,
        VM_GAS_BUDGET,
    )
    .expect("post-deposit warmup view");
    assert_eq!(warmed_post_dep_assets, ref_after_deposit_assets);
    assert_eq!(warmup_gas_2, warmup_gas);
    let (vm_burned_warm_2, warm_withdraw_gas_2) = execute_staged_withdraw(
        &slice.bytecode,
        &mut warm_wd_view_host,
        &mut warm_wd_view_port,
        ALICE_ADDR,
        WITHDRAW_ASSETS,
        VM_GAS_BUDGET,
    )
    .expect("view-warmed withdraw succeeds");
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
    let mut cold_dep_port_2 = seed_vault_state(&mut cold_dep_view_2);
    let mut cold_dep_host_2 = NearHost::new(
        TestNearBackend::new(cold_dep_kv_2.clone()),
        slice.program_id,
        false,
    );
    let (vm_minted_cold_2, cold_deposit_gas_2) = execute_staged_deposit(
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

    // 7. Pin exact deterministic cold/warm gas values and verify `gas-v1` delta.
    let expected_delta = expected_cold_vs_warm_delta(&slice.key_lengths);
    assert_eq!(expected_delta, PINNED_COLD_WARM_DELTA_GAS);
    assert_eq!(warmup_gas, PINNED_WARMUP_VIEW_GAS);
    assert_eq!(cold_deposit_gas, PINNED_DEPOSIT_COLD_GAS);
    assert_eq!(warm_deposit_gas, PINNED_DEPOSIT_WARM_GAS);
    assert_eq!(cold_withdraw_gas, PINNED_WITHDRAW_COLD_GAS);
    assert_eq!(warm_withdraw_gas, PINNED_WITHDRAW_WARM_GAS);
    assert!(warm_deposit_gas <= cold_deposit_gas);
    assert!(warm_withdraw_gas <= cold_withdraw_gas);
    assert_eq!(cold_deposit_gas - warm_deposit_gas, expected_delta);
    assert_eq!(cold_withdraw_gas - warm_withdraw_gas, expected_delta);

    std::println!(
        "MORPHO_SLICE_METRICS: rvm_bytes={} funcs={} code_bytes={} statics={} key_lens={:?}",
        slice.bytecode.len(),
        slice.function_count,
        slice.code_bytes,
        slice.static_count,
        slice.key_lengths,
    );
    std::println!(
        "MORPHO_GAS_MEASUREMENTS: warmup_view={} deposit_cold={} deposit_warm={} withdraw_cold={} withdraw_warm={} expected_delta={}",
        warmup_gas,
        cold_deposit_gas,
        warm_deposit_gas,
        cold_withdraw_gas,
        warm_withdraw_gas,
        expected_delta,
    );
}

#[test]
fn failing_vm_paths_roll_back_host_asset_port_and_leave_vm_storage_unchanged() {
    let slice = build_lowered_morpho_slice();

    // Seed baseline state.
    let kv = Rc::new(RefCell::new(KvState::default()));
    let mut view = NamespacedKvView::new(kv.clone(), slice.program_id);
    let mut port = seed_vault_state(&mut view);
    let initial_entries = kv.borrow().entries.clone();
    let initial_port = port.clone();

    // Case 1: Deposit fails with OutOfGas after host pre-staged transfer_from.
    // Both balances AND finite allowance in MemoryAssetPort must roll back.
    {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_deposit(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            1_500,
            25_000, // enough to load, not enough for all storage reads/writes
        )
        .expect_err("tight budget deposit must trap OutOfGas");
        assert_eq!(err, ErrorCode::OutOfGas);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 2: Deposit traps Overflow (207, assets * total_shares > u64::MAX)
    // after pre-staging a large transfer_from; port and storage must roll back.
    {
        let mut big_port = port.clone();
        let huge_deposit: u64 = 2_000_000_000; // 2e9 * 1.0001e10 > u64::MAX
        big_port
            .mint(ALICE_ADDR, U256::from_u64(huge_deposit))
            .expect("mint huge");
        big_port.set_allowance(ALICE_ADDR, VAULT_ADDR, U256::from_u64(huge_deposit));
        let big_port_snapshot = big_port.clone();

        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_deposit(
            &slice.bytecode,
            &mut host,
            &mut big_port,
            ALICE_ADDR,
            huge_deposit,
            VM_GAS_BUDGET,
        )
        .expect_err("overflowing deposit must trap Overflow");
        assert_eq!(err, ErrorCode::Overflow);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(big_port, big_port_snapshot);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 3: Withdraw exceeds Alice's share balance (while <= vault total_assets).
    // Alice holds 40% of shares (~4,938 assets); withdrawing 8,000 must abort
    // UserAbort without mutating storage or applying any asset transfer.
    {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            8_000,
            VM_GAS_BUDGET,
        )
        .expect_err("withdraw above user shares must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 4: Withdraw exceeds total_assets -> UserAbort, zero state/port change.
    {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            INITIAL_TOTAL_ASSETS + 1,
            VM_GAS_BUDGET,
        )
        .expect_err("withdraw above total_assets must abort");
        assert_eq!(err, ErrorCode::UserAbort);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 5: Withdraw traps OutOfGas -> zero state/port change.
    {
        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw(
            &slice.bytecode,
            &mut host,
            &mut port,
            ALICE_ADDR,
            500,
            25_000,
        )
        .expect_err("tight budget withdraw must trap OutOfGas");
        assert_eq!(err, ErrorCode::OutOfGas);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(port, initial_port);
        assert!(kv.borrow().logs.is_empty());
    }

    // Case 6: Withdraw VM succeeds, then host MemoryAssetPort::transfer fails
    // (illiquid vault) -> buffered VM storage writes and logs are discarded so
    // both VM storage and host asset balances remain unchanged.
    {
        let mut dry_port = MemoryAssetPort::new(ASSET_DECIMALS);
        dry_port
            .mint(VAULT_ADDR, U256::from_u64(100))
            .expect("mint small vault balance");
        let dry_port_snapshot = dry_port.clone();

        let mut host = NearHost::new(TestNearBackend::new(kv.clone()), slice.program_id, false);
        let err = execute_staged_withdraw(
            &slice.bytecode,
            &mut host,
            &mut dry_port,
            ALICE_ADDR,
            500,
            VM_GAS_BUDGET,
        )
        .expect_err("illiquid vault transfer must fail and discard VM writes");
        assert_eq!(err, ErrorCode::HostError);
        assert_eq!(kv.borrow().entries, initial_entries);
        assert_eq!(dry_port, dry_port_snapshot);
        assert!(kv.borrow().logs.is_empty());
    }
}

#[path = "support/morpho_install.rs"]
mod morpho_install;

pub(crate) fn fixture() -> (Vec<u8>, usize) {
    (build_lowered_morpho_slice().bytecode, 3)
}

#[test]
fn independent_state_install_and_reload() {
    let (code, exports) = fixture();
    let manifest = morpho_install::manifest_for(&code, exports)
        .encode()
        .unwrap();
    morpho_install::round_trip(&code, &manifest, exports);
}
