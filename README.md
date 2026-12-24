<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF

MojoBPF compiles eBPF programs written in Mojo into standard BPF object
files that libbpf and `bpftool` load into the Linux kernel.

This program counts the IPv4 packets of each IP protocol:

```mojo
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
from mojobpf.maps import ArrayMap
from mojobpf.packet import XdpCtx, load_u8, packet_addr, packet_base, packet_short

comptime packets = ArrayMap["proto_packets", UInt64, 256]


@export
def count(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 2  # XDP_PASS: let the packet continue
    var data = packet_base(packet_addr(frame, 0))
    if load_u8(data, 12) != 0x08 or load_u8(data, 13) != 0x00:
        return 2  # not IPv4
    var seen = packets.lookup(UInt32(load_u8(data, 23)))
    if seen:
        seen.add(1)  # atomic, so that CPUs do not lose counts
    return 2
```

The map is declared in the source. You write ordinary `if` statements,
loops and functions, and the kernel checks that the program is safe.

## Try it

You need Linux on an x86-64-v3 CPU with glibc 2.34 or later,
[Pixi](https://pixi.sh/latest/installation/) and about 6 GiB of free disk
space. The first run downloads the compilers. You do not need root.

```sh
git clone --depth 1 --branch v1.1.0 https://github.com/mingulov/mojobpf.git
cd mojobpf
sh quickstart/counter --manifest examples/protocol_counter/mojobpf.toml
```

Look for `ELF inspection OK`. The object is `out/protocol_counter.bpf.o`.
Nothing was loaded into a kernel. The
[protocol counter](examples/protocol_counter/README.md) also counts bytes, and
shows how to load it in a virtual machine and read the map.
The [quickstart](docs/quickstart.md) takes you from an empty directory to a
program that runs on a kernel.

## What it can do

* XDP programs. Also tracepoint (`sys_enter_getpid` only), socket filter, TC
  classifier and uprobe programs, with the limits in
  [compatibility](docs/compatibility.md#program-types).
* Array, hash, LRU hash and per-CPU maps with names, sizes and types of your
  own, and ring buffers.
* Struct keys and values, arrays inside them, atomic add.
* Integers of 8 to 64 bits, loops and functions.

## What it cannot do

* It compiles a [subset of Mojo](docs/supported-subset.md). There is no heap,
  no strings, no floating point, no exceptions and no recursion.
* It offers only the kernel helpers that the [SDK](docs/sdk.md) wraps. You
  cannot call another one.
* CO-RE (reading kernel structures on different kernels) covers one field.

## The kernel verifier

The Linux kernel checks every eBPF program before it runs. A missing null
check or a read past the end of a packet builds without an error, and the
kernel refuses it. To see the answer of your kernel, in a virtual machine:

```bash
mojobpf verify --kernel --object out/protocol_counter.bpf.o
```

It needs the installed `mojobpf` command, virtme-ng and QEMU; see
[step 7 of the quickstart](docs/quickstart.md#7-load-in-a-disposable-guest).
When the kernel refuses a program, the output says why and what to change.

## The user-space side in Mojo

[libbpf-mojo](https://github.com/mingulov/libbpf-mojo) is a separate library
that opens BPF objects from a Mojo program, through libbpf. See the
[XDP counter example](examples/xdp_counter/README.md).

## More

* [Examples](examples/) and [installation](docs/install.md)
* [SDK](docs/sdk.md), [supported subset](docs/supported-subset.md),
  [diagnostics](docs/diagnostics.md)
* [Compatibility](docs/compatibility.md) and
  [release notes](docs/release-notes-1.1.0.md)
* [How it works](docs/architecture.md) and [artifact format](docs/artifact-format.md)
* [Contributing](AGENTS.md)

## License

First-party material uses **Apache-2.0 WITH LLVM-exception**. See
[LICENSE](LICENSE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[licensing](docs/licensing.md). Dependencies keep their own licenses. For now
the build accepts only programs under that same license (`MBPF704`). A license
declaration in an ELF file must be true for the program; do not change it to
get access to a kernel function.

MojoBPF is an independent open-source project and is not affiliated with or
endorsed by Modular, Inc.

MAX® and Mojo® are trademarks of Modular, Inc. used under license.
Attribution follows [Modular's policy](https://www.modular.com/legal/trademark).
