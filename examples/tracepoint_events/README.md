<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Tracepoint events example

`emitter.mojo` sends one 32-byte event record through a ring buffer for each
`getpid` call of one thread. It fills the record on the stack and copies it
into the ring with `bpf_ringbuf_output`.

| Array entry | Holds |
|---|---|
| 0 | the thread ID to watch; you set it |
| 1 | the number of attempts, which is the next sequence number |
| 2 | the records sent |
| 3 | the failed outputs, when the ring was full |

`emitter_small.mojo` with `mojobpf-small.toml` is the same program with a ring
of one page, 4096 bytes, to see what happens when it is full.
`emitter_tgid_mutated.mojo` compares the process ID instead of the thread ID,
and `emitter_v2_mutated.mojo` writes another version number; tests use them.

## Build

From the repository root, with the installed `mojobpf`
tool and a lockfile for your machine (see
[installation](../../docs/install.md#lockfile-for-your-machine)):

```bash
mojobpf build --manifest examples/tracepoint_events/mojobpf.toml --out-dir out \
    --lockfile <your-lockfile>
mojobpf inspect --object out/tracepoint_events.bpf.o \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

## Lost records

A lost record leaves a gap in the sequence numbers. `check_event_run` counts
gaps only between received records: if the last attempts failed, there is no
gap to see. The number of missing records at the end is
`attempted - 1 - report.last_sequence`; add it to the gaps that you give to
`check_accounting`. When the consumer has read everything, the records
received equal entry 2.

The process and thread IDs are those of the first PID namespace, so in a
container they differ from what `gettid()` returns.

To write the record straight into the ring, see
[ring buffer reservation](../ringbuf_reserve/README.md). The test on real
kernels is `tests/kernel/test_tracepoint_events.py`.
