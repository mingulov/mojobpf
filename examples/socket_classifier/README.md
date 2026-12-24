<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Socket classifier example

`socket.mojo` is a Mojo-authored socket-filter program. Classic
socket filters cannot read the kernel socket-filter context
(`struct __sk_buff` `data`/`data_end` words) directly — the
verifier rejects those context offsets for this program type —
so the program reads the packet through the `skb_load_bytes`
helper into an initialized key slot and returns a verdict:

| input                                   | result   |
| --------------------------------------- | -------- |
| frame >= 15 bytes, bit 0 of byte 14 set | `0`      |
| anything else (clear bit, short frame)  | `64`     |

Short frames take the pass path through the helper status:
`skb_load_bytes` fails closed on overrun, and the program
returns `64` on any nonzero status. Short frames are ordinary
traffic under this rule, so the short-input action passes,
mirroring the packet classifier's documented short-input
convention rather than the SDK's fail-closed guard idiom.

## Build

From the repository root, with the installed `mojobpf`
tool and a lockfile for your machine (see
[installation](../../docs/install.md#lockfile-for-your-machine)):

```bash
mojobpf build --manifest examples/socket_classifier/mojobpf.toml --out-dir out \
    --lockfile <your-lockfile>
mojobpf inspect --object out/socket_classifier.bpf.o \
    --profile linux-bpfel-v3-net \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```
