<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Uprobe counter example

`counter.mojo` counts the calls of a function in a user program that have one
value as their first argument. Entry 0 of its array map holds the value to
look for, which you set, and entry 1 the count.

`target.c` is a program to try it on. Build it in this folder:

```bash
cc -no-pie -fno-pie -O2 -o uprobe_target target.c
```

`counter_inverted_mutated.mojo` counts all other calls instead; tests use it.

## Build

From the repository root, with the installed `mojobpf`
tool and a lockfile for your machine (see
[installation](../../docs/install.md#lockfile-for-your-machine)):

```bash
mojobpf build --manifest examples/uprobe_counter/mojobpf.toml --out-dir out \
    --lockfile <your-lockfile>
mojobpf inspect --object out/uprobe_counter.bpf.o \
    --profile linux-bpfel-v3-uprobe \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

## Notes

`uprobe_first_arg` reads the register `rdi`, so this works on x86-64 only, and
only at the start of a function. The object does not name what to attach to:
the loader chooses the program and the symbol. A manifest may hold one uprobe
program.

The test on real kernels is `tests/kernel/test_uprobe_register.py`.
