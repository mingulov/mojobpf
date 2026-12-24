<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Ring buffer reservation example

`emitter.mojo` sends one 32-byte event record through a ring buffer for each
`getpid` call of one thread. It reserves room in the ring, writes the record
there and submits it.

| Array entry | Holds |
|---|---|
| 0 | the thread ID to watch; you set it |
| 1 | the number of attempts, which is the next sequence number |
| 2 | the records submitted |
| 3 | the failed reservations, when the ring was full |

The [tracepoint events](../tracepoint_events/README.md) example uses the same
record and the same entries. This program needs the profile
`linux-bpfel-v3-reserve`.

## Build

From the repository root, with the installed `mojobpf`
tool and a lockfile for your machine (see
[installation](../../docs/install.md#lockfile-for-your-machine)):

```bash
mojobpf build --manifest examples/ringbuf_reserve/mojobpf.toml --out-dir out \
    --lockfile <your-lockfile>
mojobpf inspect --object out/ringbuf_reserve.bpf.o \
    --profile linux-bpfel-v3-reserve \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

## Reserve or copy

Submit or discard each reserved record exactly once on every path; the build
refuses anything else (`MBPF307`). `bpf_ringbuf_discard` releases a record
without sending it.

Reserving saves a copy. If the record is ready on the stack anyway,
`bpf_ringbuf_output` in the tracepoint events example is simpler.

A lost record leaves a gap in the sequence numbers. If the last attempts
failed there is no gap to see, so compare entry 1 with the records you
received.

The process and thread IDs are those of the first PID namespace, so in a
container they differ from what `gettid()` returns.

The test on real kernels is `tests/kernel/test_ringbuf_reserve.py`.
