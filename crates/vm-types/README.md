# vm-types

Primitive types shared by every crate in rattle-vm:

- `Gas`, `Word`, `Value` (a 64-bit stack/local slot), `GuestAddr` (`u32`),
  `SyscallId`, `StatusCode`.
- `AccountIdV1` and `ReadContextV1` — the host context returned by the
  `READ_CONTEXT` syscall (see `docs/design/bytecode-v1.md` §SYS and
  `docs/design/syscalls-v1.md`). The guest encoding is Borsh-compatible and
  implemented dependency-free by `ReadContextV1::encode_borsh`.

`#![no_std]`, `#![forbid(unsafe_code)]`, no dependencies. Little-endian
throughout; guest addresses are 32-bit (wasm32 linear memory).

See `docs/design/CONVENTIONS.md` for the shared decisions this crate implements.
