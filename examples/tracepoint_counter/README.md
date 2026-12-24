<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Tracepoint counter example

`counter.mojo` counts the `getpid` calls of one thread. Entry 0 of its array
map holds the thread ID to watch, which you set, and entry 1 the count.

`counter_tgid_mutated.mojo` compares the process ID instead of the thread ID;
tests use it.

## Build

From the repository root, with the installed `mojobpf`
tool and a lockfile for your machine (see
[installation](../../docs/install.md#lockfile-for-your-machine)):

```bash
mojobpf build --manifest examples/tracepoint_counter/mojobpf.toml --out-dir out \
    --lockfile <your-lockfile>
mojobpf inspect --object out/tracepoint_counter.bpf.o \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

## Notes

The program attaches to `syscalls:sys_enter_getpid` only and does not read the
fields of the tracepoint.

The process and thread IDs are those of the first PID namespace, so in a
container they differ from what `gettid()` returns.
