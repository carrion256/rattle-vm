//! Gas snapshot test: `docs/gas-schedules/gas-v1.json` == compiled `vm-gas`
//! tables (`docs/design/CONVENTIONS.md` §9).
//!
//! The schedule JSON follows ashen's schema (`ashen: docs/gas-schedules/gas-v1.json`):
//!
//! ```json
//! { "id": "gas-v1", "version": 1, "schema_version": 1, "notes": "...",
//!   "tables": {
//!     "opcode_costs":  [ { "name": "...", "cost": N, "notes": "..." }, ... ],
//!     "memory_costs":  [ { "name": "...", "cost": N, "notes": "..." }, ... ],
//!     "syscall_costs": [ { "name": "...", "base": N, "per_32b_input": N?, "per_32b_output": N?, "notes": "..." }, ... ],
//!     "opcode_category_map": [ { "opcode": "...", "category": "..." }, ... ]
//!   } }
//! ```
//!
//! The test iterates every entry in the JSON and asserts the compiled table has
//! the same name/cost (`vm-gas` is `no_std`, so the numbers are compiled in as
//! const tables; no runtime JSON parsing in the shipped crate). It also checks
//! the table lengths match, so neither side can silently gain or lose a row.
//!
//! Reconciled against the landed `vm-gas` API: `GasSchedule::v1()` returns
//! `&'static GasSchedule`; lookups are `opcode_cost_by_name`,
//! `memory`, `syscall_by_name` (returning `SyscallCost { base, per_32b_input,
//! per_32b_output }`), `syscall_dispatch_base() -> Gas`; compiled rows are
//! exposed by `opcode_costs()`, `memory_costs()`, `syscall_costs()` as
//! `OpcodeCostEntry`/`MemoryCostEntry`/`SyscallCostEntry` with
//! `{name, cost}` or `{name, base, per_32b_input, per_32b_output}`.
//!
//! Update workflow is documented in `docs/design/conformance.md` §(e): change
//! `gas-v1.json` and `vm-gas` in the same change, bump the schedule id for a
//! new schedule, never edit a deployed one.

use serde_json::Value;
use std::fs;
use std::path::{Component, Path, PathBuf};
use vm_gas::GasSchedule;

fn schedule_json_path() -> PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    // Lexically normalize `..` so WASI preopens (which reject parent components)
    // and host runs resolve the same checkout path.
    let mut normalized = PathBuf::new();
    for component in Path::new(manifest_dir)
        .join("../../docs/gas-schedules/gas-v1.json")
        .components()
    {
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn load_json() -> Value {
    let path = schedule_json_path();
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
    serde_json::from_str(&text).expect("gas-v1.json is valid JSON")
}

fn json_table<'a>(tables: &'a serde_json::Map<String, Value>, key: &str) -> &'a Vec<Value> {
    tables
        .get(key)
        .unwrap_or_else(|| panic!("gas-v1.json: missing tables.{key}"))
        .as_array()
        .unwrap_or_else(|| panic!("gas-v1.json: tables.{key} must be an array"))
}

fn field_u64(item: &Value, field: &str) -> Option<u64> {
    item.get(field).and_then(Value::as_u64)
}

fn field_required_u64(item: &Value, field: &str) -> u64 {
    field_u64(item, field).unwrap_or_else(|| panic!("gas-v1.json: missing numeric `{field}`"))
}

fn field_name(item: &Value) -> &str {
    item.get("name")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("gas-v1.json: table entry missing `name`"))
}

#[test]
fn gas_v1_json_matches_compiled_tables() {
    let json = load_json();
    assert_eq!(
        json.get("id").and_then(Value::as_str),
        Some(vm_spec::GAS_SCHEDULE_ID_V1),
        "gas-v1.json id must match GAS_SCHEDULE_ID_V1"
    );

    let tables = json
        .get("tables")
        .and_then(Value::as_object)
        .expect("gas-v1.json: tables object");

    let schedule: &GasSchedule = GasSchedule::v1();

    // ---- opcode costs -------------------------------------------------------
    let json_opcodes = json_table(tables, "opcode_costs");
    assert_eq!(
        json_opcodes.len(),
        schedule.opcode_costs().len(),
        "opcode_costs table length differs between gas-v1.json and vm-gas"
    );
    for item in json_opcodes {
        let name = field_name(item);
        let expected = field_required_u64(item, "cost");
        let actual = schedule
            .opcode_cost_by_name(name)
            .unwrap_or_else(|| panic!("vm-gas missing opcode cost `{name}`"));
        assert_eq!(
            actual, expected,
            "opcode cost `{name}`: vm-gas ({actual}) != gas-v1.json ({expected})"
        );
    }

    // ---- memory costs -------------------------------------------------------
    let json_memory = json_table(tables, "memory_costs");
    assert_eq!(
        json_memory.len(),
        schedule.memory_costs().len(),
        "memory_costs table length differs between gas-v1.json and vm-gas"
    );
    for item in json_memory {
        let name = field_name(item);
        let expected = field_required_u64(item, "cost");
        let actual = schedule
            .memory(name)
            .unwrap_or_else(|| panic!("vm-gas missing memory cost `{name}`"));
        assert_eq!(
            actual, expected,
            "memory cost `{name}`: vm-gas ({actual}) != gas-v1.json ({expected})"
        );
    }

    // ---- syscall costs ------------------------------------------------------
    let json_syscalls = json_table(tables, "syscall_costs");
    assert_eq!(
        json_syscalls.len(),
        schedule.syscall_costs().len(),
        "syscall_costs table length differs between gas-v1.json and vm-gas"
    );
    for item in json_syscalls {
        let name = field_name(item);
        let expected_base = field_required_u64(item, "base");
        let expected_in = field_u64(item, "per_32b_input").unwrap_or(0);
        let expected_out = field_u64(item, "per_32b_output").unwrap_or(0);

        if name == "dispatch_base" {
            let actual = schedule.syscall_dispatch_base();
            assert_eq!(
                actual, expected_base,
                "syscall dispatch base: vm-gas ({actual}) != gas-v1.json ({expected_base})"
            );
            continue;
        }

        let actual = schedule
            .syscall_by_name(name)
            .unwrap_or_else(|| panic!("vm-gas missing syscall cost `{name}`"));
        assert_eq!(
            actual.base, expected_base,
            "syscall cost `{name}` base: vm-gas ({}) != gas-v1.json ({expected_base})",
            actual.base
        );
        assert_eq!(
            actual.per_32b_input, expected_in,
            "syscall cost `{name}` per_32b_input"
        );
        assert_eq!(
            actual.per_32b_output, expected_out,
            "syscall cost `{name}` per_32b_output"
        );
    }
}

/// Structural sanity of the canonical JSON itself (independent of `vm-gas`).
#[test]
fn gas_v1_json_has_canonical_shape() {
    let json = load_json();
    assert_eq!(json.get("id").and_then(Value::as_str), Some("gas-v1"));
    let tables = json
        .get("tables")
        .and_then(Value::as_object)
        .expect("tables object");
    for key in ["opcode_costs", "memory_costs", "syscall_costs"] {
        let entries = json_table(tables, key);
        assert!(!entries.is_empty(), "tables.{key} must not be empty");
        for item in entries {
            assert!(
                item.get("name").and_then(Value::as_str).is_some(),
                "tables.{key} entry missing name"
            );
        }
    }
    let entries = json_table(tables, "opcode_category_map");
    assert!(
        !entries.is_empty(),
        "tables.opcode_category_map must not be empty"
    );
    for item in entries {
        assert!(
            item.get("opcode").and_then(Value::as_str).is_some(),
            "opcode_category_map entry missing opcode"
        );
        assert!(
            item.get("category").and_then(Value::as_str).is_some(),
            "opcode_category_map entry missing category"
        );
    }
}

/// Every opcode's compiled category must match the canonical JSON mapping.
#[test]
fn gas_v1_opcode_category_map_matches_compiled() {
    let json = load_json();
    let tables = json
        .get("tables")
        .and_then(Value::as_object)
        .expect("tables object");
    let entries = json_table(tables, "opcode_category_map");
    let opcodes = vm_spec::opcodes::ALL_OPCODES;
    assert_eq!(
        entries.len(),
        opcodes.len(),
        "opcode category map row count"
    );
    for &op in &opcodes {
        let name = format!("{op:?}");
        let item = entries
            .iter()
            .find(|item| item.get("opcode").and_then(Value::as_str) == Some(name.as_str()))
            .unwrap_or_else(|| panic!("gas-v1.json missing opcode category for `{name}`"));
        let expected = item
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("opcode category `{name}` missing category"));
        assert_eq!(
            vm_gas::opcode_category(op).as_str(),
            expected,
            "opcode category for `{name}`"
        );
    }
}

/// The compiled tables also carry the JSON notes verbatim (`vm-gas` docs say
/// the notes are identical); keep the human notes from drifting silently.
#[test]
fn gas_v1_notes_match_compiled_tables() {
    let json = load_json();
    let tables = json
        .get("tables")
        .and_then(Value::as_object)
        .expect("tables object");
    let schedule = GasSchedule::v1();

    for item in json_table(tables, "opcode_costs") {
        let name = field_name(item);
        let expected = item.get("notes").and_then(Value::as_str).unwrap_or("");
        let row = schedule
            .opcode_costs()
            .iter()
            .find(|row| row.name == name)
            .unwrap_or_else(|| panic!("vm-gas missing opcode row `{name}`"));
        assert_eq!(row.notes, expected, "opcode notes `{name}` drifted");
    }
    for item in json_table(tables, "memory_costs") {
        let name = field_name(item);
        let expected = item.get("notes").and_then(Value::as_str).unwrap_or("");
        let row = schedule
            .memory_costs()
            .iter()
            .find(|row| row.name == name)
            .unwrap_or_else(|| panic!("vm-gas missing memory row `{name}`"));
        assert_eq!(row.notes, expected, "memory notes `{name}` drifted");
    }
    for item in json_table(tables, "syscall_costs") {
        let name = field_name(item);
        let expected = item.get("notes").and_then(Value::as_str).unwrap_or("");
        let row = schedule
            .syscall_costs()
            .iter()
            .find(|row| row.name == name)
            .unwrap_or_else(|| panic!("vm-gas missing syscall row `{name}`"));
        assert_eq!(row.notes, expected, "syscall notes `{name}` drifted");
    }
}
