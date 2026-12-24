<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Function call example

`decision.mojo` is an XDP program whose decision is made in a function that is
not inlined, so the object holds a real BPF-to-BPF call. It drops a packet of
at least 15 bytes when bit 0 of byte 14 is set, and passes all others.

| Fixture | Bytes | Byte 14 | Result |
|---|---|---|---|
| `pkt_drop.bin` | 60 | `0x01` | `1` (`XDP_DROP`) |
| `pkt_pass.bin` | 60 | `0x00` | `2` (`XDP_PASS`) |
| `pkt_short.bin` | 10 | none | `2` (`XDP_PASS`) |

`decision_mutated.mojo` has no call and the opposite rule; tests use it.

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

## Notes

The profile `linux-bpfel-v3-subprog` allows one function that is not inlined,
marked `@export` and `@no_inline`, with the C ABI. It cannot access maps. Other
profiles refuse the call. Mark all other functions `@inline(.always)`. See the
[supported subset](../../docs/supported-subset.md).

The test on real kernels is `tests/kernel/test_subprog_calls.py`.
