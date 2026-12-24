<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Hash counter example

`counter.mojo` is a Mojo-authored XDP program that counts
invocations through a hash map: on every execution it adds one to
the value stored under key 0 of the single-entry hash map and
returns `2` (`XDP_PASS`). On a lookup miss (key 0 absent) it
returns `2` without touching the map. With the value initialized
to N by userspace, K sequential invocations observe exactly N +
K; on a fresh map every key misses until an update creates it,
so the program never inserts entries by itself.

`mojobpf.toml` declares the counter shape under the hash
capability profile (`linux-bpfel-v3-hash`): key 0 holds the
invocation count as a `u64`.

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
