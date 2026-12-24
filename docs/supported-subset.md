<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Supported language subset

A kernel program is Mojo code without the Mojo runtime. This page says what
such a program may contain, what is refused, and what only the kernel checks.
The codes are explained in [diagnostics](diagnostics.md).

These rules are for programs without CO-RE relocations. A program that uses
`mojobpf.core` must have a fixed shape; see
[architecture](architecture.md#programs-with-co-re-relocations).

## The program

* The source file has an `SPDX-License-Identifier` line (`MBPF707`).
* The entry is one `@export` function with the C ABI. It takes the context
  pointer and returns `Int32`. One manifest program is one entry and gives one
  object; a manifest may list several programs.
* A program that declares a map in the source may give the entry any name. A
  program without such a declaration uses the fixed name of its type:
  `xdp_entry`, `trace_entry`, `socket_entry`, `tc_entry` or `uprobe_entry`
  (`MBPF213`,
  `tests/compile/test_general_programs.py::test_free_entry_names_need_source_declared_maps`).
* The program types and sections are listed in
  [compatibility](compatibility.md#program-types).
* Other modules of your project may hold helpers and map declarations.

## What you may use

* Integers of 8 to 64 bits, signed and unsigned, and pointers.
* `if`, `while`, `for`, `break`, `return`.
* Functions of your own. They must be inlined into the entry; mark them
  `@inline(.always)`. Under the profile `linux-bpfel-v3-subprog` one function
  may be `@no_inline`; it cannot access maps.
* Structs and local arrays of a constant size. A local array starts as zeros.
* The modules of the [SDK](sdk.md), and `std.bit`.

## What is refused

The build stops with a code, the line of your source and what to change
(`tests/compile/test_general_programs.py::test_refused_program_names_code_line_and_remedy`).

| What | Code |
|---|---|
| Floating point, integers over 64 bits, vectors, a large struct or array copied as one value | `MBPF305` |
| Strings and other constant or global data | `MBPF309` |
| `print`, unknown functions, indirect calls, a map access outside the entry | `MBPF303` |
| Recursion | `MBPF312` |
| A path that aborts, a block copy too long for BPF | `MBPF304` |
| Inline assembly that is not the SDK's | `MBPF306` |
| An array whose length is not constant, more than 512 bytes of stack | `MBPF310` |
| A value used before it is set; a constant shift by the width or more | `MBPF311` |
| A kernel address stored in a map or packet, used as a key or value, or returned | `MBPF316` |
| An atomic add to 8 or 16 bits, other atomic or volatile access | `MBPF322` |
| A map that the kernel cannot create, a key or value type with padding | `MBPF335` |
| One map name with two declarations that differ | `MBPF336` |
| Maps in the source and handles of manifest maps together | `MBPF337` |
| A second exported function, a wrong entry signature | `MBPF302` |
| A helper reading or writing past a variable or a record | `MBPF314` |

Code that the Mojo compiler itself refuses gives `MBPF106` with its message.

## What only the kernel checks

A program that builds can still be refused when it is loaded. The kernel
verifier checks

* that a lookup result is tested before use
  (`tests/compile/test_general_programs.py::test_missing_null_check_still_builds`),
* that every packet read has a length check in front,
* that every variable index stays inside the map value or the stack,
* that every loop ends and the program is not too long,
* that the program type may call each helper.

`mojobpf verify --kernel` loads the object in a virtual machine and explains a
refusal. The kernel does not know the size of your arrays, only of the whole
map value or stack; see [arrays](sdk.md#arrays-in-keys-and-values).

## Limits

| What | Limit |
|---|---|
| Stack | 512 bytes |
| Maps declared in the source | 64 in one program |
| Map name | 15 characters |
| Key | 1 to 512 bytes, and it must fit the stack |
| Value | at least 1 byte; a value used only through `lookup` may be larger than the stack |
| `max_entries` | 1 to 4294967295; the kernel may refuse a large map |
| Loop rounds | decided by the kernel |

* A loop with a constant number of rounds is often unrolled. See
  [loops](sdk.md#loops) for packet bytes in long loops.
* Linux 6.6 refuses a loop that is closed without a jump. The build compiles
  such an object again; if the loop stays, it warns with `MBPF339`.
* Struct keys and values are described in the object by size only, so
  `bpftool` shows their bytes without field names.
* Ring buffers must be declared in the manifest, with 4096 or 131072 bytes.
  So must all other maps of such a program.
* The only atomic operation is adding to a 32-bit or 64-bit integer in a map.

## Two things that give zero

An element of a local array that was never set reads 0, and so does a field
that only some branches set
(`tests/compile/test_general_programs.py::test_unset_array_elements_are_zero`).
An array index past the end of a local array has no defined result, as in C.
