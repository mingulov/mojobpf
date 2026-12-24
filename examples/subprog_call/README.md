<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Subprogram-call decision example

`decision.mojo` is a Mojo-authored XDP program that classifies
packets through one static subprogram call: frames of at least
15 bytes with bit 0 of byte 14 set return `XDP_DROP` (1),
everything else returns `XDP_PASS` (2). Frames shorter than 15
bytes take the pass path through the explicit bounds check. The
bit test itself lives in the `decide` subprogram, so every
full-size frame's action is computed through the call: a
`pkt_drop.bin` frame (byte 14 = `0x01`) returns exactly 1, a
`pkt_pass.bin` frame (byte 14 = `0x00`) returns exactly 2, and
the 10-byte `pkt_short.bin` frame returns exactly 2.

`decision_mutated.mojo` is the call-free inverted mutant: the
same rule with the bit test flipped inline and no call at all,
so the two full-size fixtures swap their actions (drop returns
2, pass returns 1). It builds under the base profile and proves
the suites notice when the call disappears.

`mojobpf.toml` declares the decision program under the
subprogram capability profile (`linux-bpfel-v3-subprog`) with
no maps: the call shape needs no map or helper vocabulary.

## Build

From the repository root, with the installed `mojobpf`
tool and a lockfile for your machine (see
[installation](../../docs/install.md#lockfile-for-your-machine)):

```bash
mojobpf build --manifest examples/subprog_call/mojobpf.toml --out-dir out \
    --lockfile <your-lockfile>
mojobpf inspect --object out/subprog_decision.bpf.o \
    --profile linux-bpfel-v3-subprog \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

## Call discipline

This profile allows one function that is not inlined, spelled here as
`@export` and `@no_inline` with the C ABI and the signature
`(UInt64) -> UInt64`. It cannot access maps. Other profiles refuse the
call. See the [supported subset](../../docs/supported-subset.md).

## Measured behavior

In a disposable guest on each supported kernel lane, the base
board is drop/pass/short = 1/2/2 with distinct actions across
the two full-size fixtures, the rebuilt mutant boards 2/1/2, and
the entry-first twin matches the base rule — so the callee
executes and computes an input-dependent result through the
call. The verifier log of a successful load shows the
subprogram (`func#0`/`func#1` with the relocated call and
caller/callee frames). Every load reports `cleanup_ok`, both
pins are absent afterwards, and the final program/map listing
carries none of our names. The kernel suite proving this is
`tests/kernel/test_subprog_calls.py` (eleven tests: fixture
bytes, base, mutant, second order, stale, verifier log,
callee null-load, FD lifecycle, provenance, object hashes,
license).
