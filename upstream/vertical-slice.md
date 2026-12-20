# First native vertical slice

The smallest complete native program slice is specified and implemented
in Laju source: a Linux x86-64 ELF64 executable that exits with a
constant status code. It is the executable form of:

```laju
fn main() i32 {
    return 42;
}
```

The test program is `tests/exit42.laju`. The implementation is
`write_elf64_exit_executable` and the general
`write_elf64_executable` in `src/compiler/executable.laju`, composing
the ELF64 header and load-segment writers in `src/compiler/object.laju`
with the x86-64 encoders in `src/compiler/codegen_x64.laju`. No
assembler, linker, compiler backend, or other programming language is
involved in producing these bytes.

## Status

Implemented in Laju source and specified byte for byte below. Not yet
executed by a Laju compiler stage, because no stage 0 seed artifact
exists yet (see [stage0.md](stage0.md)). The golden byte sequence
itself has been verified outside the repository: the exact 132 bytes
below were assembled from the documented field values, written to a
file, marked executable, and run on Linux x86-64, where the process
exited with status 42. That verification proves the output format is a
valid executable. It does not prove that a Laju compiler produced it,
and no such claim is made. When a pinned seed exists, the first
acceptance test is that the Laju implementation emits exactly these
bytes for `tests/exit42.laju` and the resulting file exits with
status 42.

## Layout

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 64 | ELF64 header: `ET_EXEC`, `EM_X86_64`, entry `0x400078`, program header offset 64, one program header, no section headers |
| 64 | 56 | One `PT_LOAD` program header: offset 0, virtual address `0x400000`, file and memory size 132, flags read + execute, alignment `0x1000` |
| 120 | 12 | Machine code: `mov eax, 60`; `mov edi, 42`; `syscall` |

The load address is `0x400000` and the whole file is mapped by the
single load segment, so the entry address is the load address plus the
120-byte text offset. System call 60 is `exit` on Linux x86-64, with
the status in `edi`. There is no interpreter and no dynamic section:
the kernel loader maps the segment and jumps to the entry address.

The exit status is restricted to `0..=255`. The operating system
reports only the low eight bits of an exit status, so a wider constant
is rejected with `EmitError::ExitCodeOutOfRange` instead of being
silently truncated. An empty output buffer is required, and the
general writer rejects empty machine-code text.

## Golden bytes

The complete 132-byte executable for exit status 42:

```text
7f454c46020101000000000000000000
02003e00010000007800400000000000
40000000000000000000000000000000
00000000400038000100400000000000
01000000050000000000000000000000
00004000000000000040000000000000
84000000000000008400000000000000
0010000000000000b83c000000bf2a00
00000f05
```

SHA-256 of the 132 bytes:

```text
de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179
```

## Next slices

Each following slice keeps the same byte-exact discipline and adds one
capability, with golden bytes or an expected exit status pinned before
the implementation is claimed:

1. Constant arithmetic folded at compile time (`return 20 + 22;`
   produces the same executable as `return 42;`).
2. A function call with an argument and a return value in registers,
   following the System V AMD64 calling convention.
3. A conditional branch and a loop with a stack frame for locals
   (`tests/while.laju`, expected exit status 0).
4. Recursion (`tests/fib.laju`, expected exit status 55).
5. Writing to standard output with the `write` system call, which
   requires a read-only data segment and length-prefixed strings.

Windows x86-64 (COFF/PE) and macOS AArch64 (Mach-O) are separate
target slices with their own layouts, golden bytes, and test results.
Support for a target is claimed only after its slice passes on that
target.
