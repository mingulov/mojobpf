<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# XDP classifier example

`xdp_pass.mojo` is a Mojo-authored XDP program. It reads the kernel XDP
context (packet `data`/`data_end` offsets) and returns an action code:

| input                                   | result              |
| --------------------------------------- | ------------------- |
| frame >= 15 bytes, bit 0 of byte 14 set | `1` (`XDP_DROP`)    |
| anything else (clear bit, short frame)  | `2` (`XDP_PASS`)    |

The bounds check is explicit: frames shorter than 15 bytes return `2`
without touching packet bytes. `xdp_pass_mutated.mojo` is identical except
that the bit test is inverted (drops when the bit is clear), so the two
fixtures below swap their expected actions; it exists for behavior-change
proofs.

## Build

From the repository root, with the installed `mojobpf`
tool and a lockfile for your machine (see
[installation](../../docs/install.md#lockfile-for-your-machine)):

```bash
mojobpf build --manifest examples/xdp_pass/mojobpf.toml --out-dir out \
    --lockfile <your-lockfile>
mojobpf inspect --object out/xdp_pass.bpf.o \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

## Fixtures

| file            | bytes | byte 14 | base action | mutated action |
| --------------- | ----- | ------- | ----------- | -------------- |
| `pkt_drop.bin`  | 60    | `0x01`  | `1`         | `2`            |
| `pkt_pass.bin`  | 60    | `0x00`  | `2`         | `1`            |
| `pkt_short.bin` | 10    | n/a     | `2`         | `2`            |

All other bytes are zero. Feed a fixture to the kernel test-run entry with
`--data-in`; never rely on the harness default input for this program.
