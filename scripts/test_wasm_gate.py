"""Tests for scripts/wasm_gate.py (Gate 2 artifact checks)."""

import unittest
from tempfile import NamedTemporaryFile

from scripts import wasm_gate

WASM_HEADER = b"\0asm\x01\0\0\0"


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return uleb(len(raw)) + raw


def section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + uleb(len(payload)) + payload


def module(*, code_body: bytes = b"\x00\x0b", imports: bytes | None = None,
           memory: bytes | None = None, table: bytes | None = None,
           extra: bytes = b"") -> bytes:
    out = bytearray(WASM_HEADER)
    if imports is not None:
        out += section(2, imports)
    out += section(1, uleb(1) + b"\x60\x00\x00")
    out += section(3, uleb(1) + uleb(0))
    out += section(4, table if table is not None else uleb(1) + b"\x70\x00\x00")
    out += section(5, memory if memory is not None else uleb(1) + b"\x00\x01")
    out += section(0x0A, uleb(1) + uleb(len(code_body)) + code_body)
    out += extra
    return bytes(out)


class WasmGateTests(unittest.TestCase):
    def test_valid_module_passes(self) -> None:
        self.assertEqual(wasm_gate.check_wasm(module()), [])
        imported = uleb(1) + name("env") + name("host") + b"\x00" + uleb(0)
        self.assertEqual(wasm_gate.check_wasm(module(imports=imported)), [])

    def test_bad_magic(self) -> None:
        self.assertIn("bad wasm magic/version", wasm_gate.check_wasm(b"\0asm" + b"\x02" * 4))

    def test_wrong_import_module_and_kind(self) -> None:
        bad_module = uleb(1) + name("wasi") + name("x") + b"\x00" + uleb(0)
        errors = wasm_gate.check_wasm(module(imports=bad_module))
        self.assertTrue(any("import 'wasi'" in err for err in errors), errors)
        bad_kind = uleb(1) + name("env") + name("x") + b"\x02" + b"\x00" + uleb(1)
        self.assertTrue(any("kind=2" in err for err in wasm_gate.check_wasm(module(imports=bad_kind))))

    def test_memory_and_table_counts(self) -> None:
        no_memory = wasm_gate.check_wasm(module(memory=uleb(0)))
        self.assertTrue(any("memory count 0" in err for err in no_memory), no_memory)
        two_memories = uleb(2) + b"\x00\x01" * 2
        self.assertTrue(any("memory count 2" in err for err in wasm_gate.check_wasm(module(memory=two_memories))))
        two_tables = uleb(2) + b"\x70\x00\x00" * 2
        self.assertTrue(any("table count 2" in err for err in wasm_gate.check_wasm(module(table=two_tables))))

    def test_float_types_rejected(self) -> None:
        f32_sig = section(1, uleb(1) + b"\x60" + uleb(1) + b"\x7D" + uleb(0))
        sig_errors = wasm_gate.check_wasm(WASM_HEADER + f32_sig + module()[8:])
        self.assertTrue(any("float type" in err for err in sig_errors), sig_errors)
        float_local = b"\x01\x01\x7C\x0b"
        local_errors = wasm_gate.check_wasm(module(code_body=float_local))
        self.assertTrue(any("float type" in err for err in local_errors), local_errors)
        float_global = section(6, uleb(1) + b"\x7D\x00\x00")
        self.assertTrue(any("float type" in err for err in wasm_gate.check_wasm(module(extra=float_global))))

    def test_float_opcode_rejected_without_false_positive_in_immediate(self) -> None:
        float_op = b"\x00\x43\x00\x00\x00\x00\x0b"
        errors = wasm_gate.check_wasm(module(code_body=float_op))
        self.assertTrue(any("0x43" in err for err in errors), errors)
        # i32.const 0x43 encodes 0x41 0x43 (signed LEB) and must pass.
        i32_imm = b"\x00\x41\x43\x1a\x0b"
        self.assertEqual(wasm_gate.check_wasm(module(code_body=i32_imm)), [])

    def test_size_budget(self) -> None:
        custom = section(0, b"\x00")
        huge = module(extra=custom + b"\x00" * wasm_gate.MAX_SIZE)
        errors = wasm_gate.check_wasm(huge)
        self.assertTrue(any(f">= {wasm_gate.MAX_SIZE}" in err for err in errors), errors)

    def test_cli_exit_codes(self) -> None:
        with NamedTemporaryFile(suffix=".wasm") as tmp:
            tmp.write(module())
            tmp.flush()
            self.assertEqual(wasm_gate.main(["wasm_gate", tmp.name]), 0)
            tmp.seek(0)
            tmp.write(b"nope")
            tmp.truncate()
            tmp.flush()
            self.assertEqual(wasm_gate.main(["wasm_gate", tmp.name]), 1)


if __name__ == "__main__":
    unittest.main()
