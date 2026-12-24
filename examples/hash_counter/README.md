<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Hash counter example

`counter.mojo` is an XDP program that adds one to the value under key 0 of a
hash map and passes the packet. If the key does not exist, it changes nothing,
so create the entry before you attach the program.

## Build

From the repository root, with the installed `mojobpf`
tool and a lockfile for your machine (see
[installation](../../docs/install.md#lockfile-for-your-machine)):

```bash
mojobpf build --manifest examples/hash_counter/mojobpf.toml --out-dir out \
    --lockfile <your-lockfile>
mojobpf inspect --object out/hash_counter.bpf.o \
    --profile linux-bpfel-v3-hash \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

## Scope

This program only counts, through key 0 of a hash map declared in the
manifest. It updates with `BPF_ANY` (create or replace). To declare a hash
map in the source, see the [protocol counter](../protocol_counter/README.md).
