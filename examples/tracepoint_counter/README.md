<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Tracepoint counter example

`counter.mojo` is a Mojo-authored tracepoint program that counts
`getpid` calls from one thread: on every
`syscalls:sys_enter_getpid` event it compares the low 32 bits of
the helper-14 word (the TID) against the filter in entry 0 of the
two-entry array map and adds one to the counter in entry 1 only
on a match, returning `0`. On a lookup miss or a filter mismatch
it returns `0` without touching the counter. With entry 0 holding
a monitored TID and entry 1 starting at 0, exactly the monitored
thread's `getpid` calls are counted; every other thread's calls,
including background system activity, are rejected by the filter.

`counter_tgid_mutated.mojo` compares the high 32 bits (the TGID)
instead of the low 32 bits (same shape, different behavior) and
exists for behavior-change proofs. `mojobpf.toml` declares the
filter shape: entry 0 is the monitored TID as a zero-extended
`u64`, entry 1 is the counter.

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

## Scope

The filter uses the low 32 bits of the helper-14 word only; the
high 32 bits (the TGID) are never compared, so a thread is never
confused with its thread group. Both sides observe the initial PID
namespace, where the helper result and `gettid()` agree. The
program reads no tracepoint context payload fields, and it attaches only to
`syscalls:sys_enter_getpid`;
other events, other filters, and per-CPU counting are unproven.

## Measured behavior

In a disposable guest on each supported kernel lane, a raw-`getpid`
workload over a handshake (no fixed sleeps) observes exactly
N=10000 counts for the monitored thread and 0 for two excluded
threads issuing 1000 calls each; with the monitored thread idle
the excluded phase observes 0; a filter naming TID 2147483647
(which no thread holds) observes 0 as a controlled mismatch; a
TGID-confused mutant observes 0 while the reloaded base still
observes N; and attaching to a missing event reports an explicit
environment-capability failure instead of passing. The kernel
suite proving this is
`tests/kernel/test_tracepoint_counter.py` (five tests: excluded,
exact, unavailability, wrong-filter, mutant-plus-stale).
