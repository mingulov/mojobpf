<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Tracepoint events example

`emitter.mojo` is a Mojo-authored tracepoint program that emits one
32-byte event record per `getpid` call from one thread: on every
`syscalls:sys_enter_getpid` event it compares the low 32 bits of
the helper-14 word (the TID) against the filter in entry 0 of the
four-entry array map and returns `0` on a mismatch without
emitting anything. On a match it takes the next per-run sequence
number from entry 1, stamps the record (version `1`, size `32`,
TGID, TID, CPU, sequence, monotonic nanoseconds), initializes
every byte, and emits it through the ring-buffer map with the
copy-output helper 130. A zero status increments the
successful-output count in entry 2; a nonzero status increments
the failed-output count in entry 3. With entry 0 holding a
monitored TID and entries 1-3 starting at 0, the producer side
reconciles attempted = successful + failed. After the producer
stops and the ring is fully drained, check received = successful
against the final counters for that run.

`check_event_run` counts gaps only **between** received records.
Sequences `0, 1` look the same whether the producer stopped after
two successes or a third output failed. For a nonempty contiguous
prefix starting at zero, `attempted - 1 - report.last_sequence`
counts the missing tail. Include it in `check_accounting`'s gap
total. If the third output succeeded but never reached the drain,
received differs from successful: do not count it as a producer
failure.

`emitter_small.mojo` is the same program against the one-page
saturation ring (4096 bytes); `emitter.mojo` uses the healthy
128 KiB ring. `emitter_tgid_mutated.mojo` compares the high 32
bits (the TGID) instead of the low 32 bits (same shape, emits
nothing) and exists for behavior-change proofs.
`emitter_v2_mutated.mojo` stamps version `2` on every record
(same shape, undecodable) and exists for decoder-liveness proofs.
`mojobpf.toml` declares the healthy shape (four-entry array plus
the 128 KiB ring); `mojobpf-small.toml` declares the saturation
shape (four-entry array plus the one-page ring).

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

## Scope

The filter uses the low 32 bits of the helper-14 word only; both
sides observe the initial PID namespace, where the helper result
and `gettid()` agree. The program reads no tracepoint context
payload fields — the context pointer is accepted but unused, and
any use is refused before code generation — and attaches only to
`syscalls:sys_enter_getpid`. This example publishes through the
copy-output helper only; explicit reservations (reserve, submit,
discard) are supported under the reservation capability profile
— see the `ringbuf_reserve` example.

## Measured behavior

In a disposable guest on each supported kernel lane, the producer
side reconciles attempted = successful + failed and the drained
records reconcile received = successful on every run: a healthy
consumer drains the full workload with zero loss and contiguous
sequences; a stopped consumer on the one-page ring observes
nonzero explicit loss with the drained records forming the exact
successful prefix; SIGKILLing the consumer between completed drain
batches loses no kernel records, and the restarted consumer resumes
with 2500 contiguous records, failed=0, at byte offset 80000; a TGID
mutant emits
nothing while the reloaded base still emits exactly; version-2
records are produced but rejected by the decoder; and an
independent C control producer validates the observer. The kernel
suite proving this is `tests/kernel/test_tracepoint_events.py`
(six tests: control, healthy, saturation, crash, mutant-plus-stale,
version gate). The loss accounting above is what the suite checks
on the forced saturation run with a stopped consumer.

## Appendix: equivalent manual pipeline (checkout only)

The same object through the manual stages, for checkout
residents who want to see every step. Prefer the `mojobpf`
route above; it passes the identical flags.

From the repository root, with the project Mojo environment active so
that `mojo` resolves:

```bash
mkdir -p out
mojo build --emit llvm \
    --target-cpu znver4 \
    --target-features +adx,+aes,+avx,+avx2,+avx512bf16,+avx512bitalg,+avx512bw,+avx512cd,+avx512dq,+avx512f,+avx512ifma,+avx512vbmi,+avx512vbmi2,+avx512vl,+avx512vnni,+avx512vpopcntdq,+bmi,+bmi2,+clflushopt,+clwb,+clzero,+crc32,+cx16,+cx8,+f16c,+fma,+fsgsbase,+fxsr,+gfni,+invpcid,+lzcnt,+mmx,+movbe,+mwaitx,+pclmul,+pku,+popcnt,+prfchw,+rdpid,+rdpru,+rdrnd,+rdseed,+sahf,+sha,+shstk,+sse,+sse2,+sse3,+sse4.1,+sse4.2,+sse4a,+ssse3,+vaes,+vpclmulqdq,+wbnoinvd,+x87,+xsave,+xsavec,+xsaveopt,+xsaves \
    -I src/mojobpf/resources/sdk \
    -o out/events.ll examples/tracepoint_events/emitter.mojo
python3 src/mojobpf/resources/adapter/mojo_ir_adapter.py --input out/events.ll \
    --output out/events.bpf.ll
llc -mtriple=bpfel -mcpu=v3 -filetype=obj out/events.bpf.ll \
    -o out/events.bpf.o
```

The `--target-cpu`/`--target-features` pair pins the frontend to
the frozen producer shape the exact-match adapter expects (the
same flags the `mojobpf build` route passes); without it the
frontend emits the build machine's CPU and the adapter refuses
the IR.

or through the installed CLI, which uses its packaged adapter by
default:

```bash
mojobpf build \
    --manifest examples/tracepoint_events/mojobpf.toml \
    --out-dir out/tracepoint-events \
    --lockfile toolchains.lock.json
```

The adapter retargets module metadata, lowers the eleven helper
pseudo-calls (four lookups, three updates, one PID/TID, one clock,
one CPU, one ring-buffer output) to their standard BPF helper-call
encoding, and appends the standard map declarations with map BTF
for both maps; every other body instruction in the adapted IR is
byte-identical to the frontend output. The resulting object loads
with unmodified libbpf/bpftool.
