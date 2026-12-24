<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# TC classifier example

`tc.mojo` is a Mojo-authored TC classifier program. It reads the
kernel TC context (`struct __sk_buff` `data`/`data_end` words),
guards the load with an explicit 15-byte length check, and returns
an action code:

| input                                   | result           |
| --------------------------------------- | ---------------- |
| frame >= 15 bytes, bit 0 of byte 14 set | `2` (`TC_ACT_SHOT`) |
| anything else (clear bit, short frame)  | `0` (`TC_ACT_OK`)   |

The bounds check is explicit: frames shorter than 15 bytes return `0`
without touching packet bytes. Short frames are ordinary traffic
under this rule, so the short-input action passes, mirroring the
packet classifier's documented short-input convention rather than
the SDK's fail-closed guard idiom.

## Build

From the repository root, with the installed `mojobpf`
tool and a lockfile for your machine (see
[installation](../../docs/install.md#lockfile-for-your-machine)):

```bash
mojobpf build --manifest examples/tc_classifier/mojobpf.toml --out-dir out \
    --lockfile <your-lockfile>
mojobpf inspect --object out/tc_classifier.bpf.o \
    --profile linux-bpfel-v3-net \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```
