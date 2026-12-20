"""Gate 2 checks for the NEAR contract wasm artifact (docs/design/conformance.md (f)).

Pure-stdlib parser: enforces <300 KiB, env-only function imports, exactly one
memory and one table, and no float types or instructions.
"""

import sys
from pathlib import Path
from typing import Final

MAX_SIZE: Final = 300 * 1024
FLOAT_VALTYPES: Final = frozenset({0x7C, 0x7D})  # f64, f32
VALUE_TYPES: Final = frozenset({0x7F, 0x7E, 0x7B, 0x70, 0x6F})
FLOAT_OPS: Final = frozenset({
    0x43, 0x44,  # f32.const, f64.const
    0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60,
    0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B,
    0x7C, 0x7D, 0x7E, 0x7F, 0xA5, 0xA6, 0xA9, 0xAA, 0xD0, 0xD1,
})
TWO_INDEX_FC: Final = frozenset({0, 2, 4, 6})
ONE_INDEX_FC: Final = frozenset({1, 3, 5, 7, 8, 9})
MEMARG_OPS: Final = frozenset(range(0x28, 0x36))
INDEX_OPS: Final = frozenset({0x0C, 0x0D, 0x10, 0x20, 0x21, 0x22, 0x23, 0x24,
                              0x25, 0x26, 0xD2})


class GateError(Exception):
    """Raised when a wasm section violates a Gate 2 rule."""


class Cursor:
    """Bounds-checked little-endian wasm byte reader."""

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise GateError("truncated wasm")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def take(self, count: int) -> bytes:
        if self.pos + count > len(self.data):
            raise GateError("truncated wasm")
        out = self.data[self.pos:self.pos + count]
        self.pos += count
        return out

    def uleb(self) -> int:
        value = 0
        shift = 0
        while True:
            byte = self.byte()
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise GateError("invalid uleb")

    def sleb(self) -> None:
        shift = 0
        while True:
            byte = self.byte()
            shift += 7
            if not byte & 0x80:
                return
            if shift > 63:
                raise GateError("invalid sleb")

    def name(self) -> str:
        try:
            return self.take(self.uleb()).decode("utf-8")
        except UnicodeDecodeError as err:
            raise GateError("invalid utf-8 name") from err

    def valtype(self, where: str) -> int:
        value = self.byte()
        if value in FLOAT_VALTYPES:
            raise GateError(f"float type in {where}")
        return value


def _block_type(c: Cursor) -> None:
    first = c.byte()
    if first in FLOAT_VALTYPES:
        raise GateError("float block type")
    if first >= 0x80:
        c.sleb()
        return


def _fc_immediates(c: Cursor, sub: int) -> None:
    if sub in TWO_INDEX_FC:
        c.uleb()
        c.uleb()
    elif sub in ONE_INDEX_FC:
        c.uleb()
    else:
        raise GateError(f"unsupported 0xfc subopcode {sub}")


def _immediates(c: Cursor, opcode: int) -> None:
    if opcode in FLOAT_OPS or opcode == 0xFD:
        raise GateError(f"forbidden instruction opcode 0x{opcode:02x}")
    if opcode in (0x02, 0x03, 0x04):
        _block_type(c)
    elif opcode == 0x0E:
        for _ in range(c.uleb() + 1):
            c.uleb()
    elif opcode == 0x11:
        c.uleb()
        c.uleb()
    elif opcode == 0x1C:
        for _ in range(c.uleb()):
            c.valtype("typed select")
    elif opcode in INDEX_OPS:
        c.uleb()
    elif opcode in MEMARG_OPS:
        c.uleb()
        c.uleb()
    elif opcode in (0x41, 0x42):
        c.sleb()
    elif opcode == 0xFC:
        _fc_immediates(c, c.uleb())


def _scan_code(c: Cursor, size: int) -> None:
    end = c.pos + size
    locals_count = c.uleb()
    for _ in range(locals_count):
        _ = c.uleb()
        if c.valtype("local") not in VALUE_TYPES:
            raise GateError("invalid local type")
    while c.pos < end:
        _immediates(c, c.byte())
    if c.pos != end:
        raise GateError("function body overran section")


def _parse_imports(c: Cursor) -> None:
    for _ in range(c.uleb()):
        module = c.name()
        field = c.name()
        kind = c.byte()
        if module != "env" or kind != 0:
            raise GateError(f"import {module!r}.{field!r} kind={kind} (want env function)")
        c.uleb()


def _parse_types(c: Cursor) -> None:
    for _ in range(c.uleb()):
        if c.byte() != 0x60:
            raise GateError("bad function type")
        for _ in range(c.uleb()):
            c.valtype("function parameter")
        for _ in range(c.uleb()):
            c.valtype("function result")


def _parse_limits(c: Cursor) -> None:
    flags = c.byte()
    c.uleb()
    if flags & 1:
        c.uleb()


def _parse_tables(c: Cursor) -> int:
    count = c.uleb()
    for _ in range(count):
        c.valtype("table element")
        _parse_limits(c)
    return count


def _parse_memories(c: Cursor) -> int:
    count = c.uleb()
    for _ in range(count):
        _parse_limits(c)
    return count


def _parse_section(section_id: int, c: Cursor) -> tuple[int, int]:
    memories = 0
    tables = 0
    if section_id == 1:
        _parse_types(c)
    elif section_id == 2:
        _parse_imports(c)
    elif section_id == 3:
        for _ in range(c.uleb()):
            c.uleb()
    elif section_id == 4:
        tables = _parse_tables(c)
    elif section_id == 5:
        memories = _parse_memories(c)
    elif section_id == 6:
        for _ in range(c.uleb()):
            c.valtype("global")
            c.byte()
    elif section_id == 0x0A:
        for _ in range(c.uleb()):
            _scan_code(c, c.uleb())
    else:
        c.pos = len(c.data)
    if c.pos != len(c.data):
        raise GateError("trailing bytes")
    return memories, tables


def check_wasm(data: bytes) -> list[str]:
    errors: list[str] = []
    if len(data) >= MAX_SIZE:
        errors.append(f"wasm size {len(data)} >= {MAX_SIZE} bytes")
    if data[:8] != b"\0asm\x01\0\0\0":
        return errors + ["bad wasm magic/version"]
    c = Cursor(data)
    c.take(8)
    memories = 0
    tables = 0
    while c.pos < len(data):
        section_id = c.byte()
        body = Cursor(c.take(c.uleb()))
        try:
            found_memories, found_tables = _parse_section(section_id, body)
            memories += found_memories
            tables += found_tables
        except GateError as err:
            errors.append(f"section {section_id}: {err}")
    if memories != 1:
        errors.append(f"memory count {memories} != 1")
    if tables != 1:
        errors.append(f"table count {tables} != 1")
    return errors


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <contract.wasm>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    try:
        errors = check_wasm(path.read_bytes())
    except OSError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    for err in errors:
        print(f"gate2: {err}", file=sys.stderr)
    if errors:
        return 1
    print(f"gate2: ok ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
