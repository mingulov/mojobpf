<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# XDP counter example

Build an eBPF program in Mojo, then open the compiled object from a
second Mojo program using libbpf. Both steps run as an ordinary user.
They do not load a program into the kernel or attach it to a network interface.

Linux eBPF lets programs run in the kernel when events occur.
An XDP program runs early in the receive path of a network interface.
If attached, this [counter](counter.mojo) would update a map for each
packet and let the packet continue.

## 1. Build with MojoBPF

Start in an empty directory on x86-64 Linux. You need Git,
[Pixi](https://pixi.sh/latest/installation/), an x86-64-v3 CPU and
glibc 2.34 or later. Allow about 6 GiB of free disk space for the first
build. Pixi downloads the compiler and build tools.

```sh
git clone --depth 1 --branch v1.1.0 https://github.com/mingulov/mojobpf.git
cd mojobpf
sh quickstart/counter
```

Look for `ELF inspection OK` and `helper IDs observed: 1, 2`. These are
the map lookup and update helpers. The object is `out/xdp_counter.bpf.o`.
You can stop here.
See [build troubleshooting](../../docs/install.md#portable-source-build) if needed.

## 2. Open the object with libbpf-mojo

For this optional step, install the
[native bridge dependencies](https://github.com/mingulov/libbpf-mojo/blob/7431c8279f09b4bf30b898683c30e38d5c8c26b1/docs/build.md#passive-inspection)
for your distribution. Stay in the `mojobpf` directory from step 1.
The first run builds a small C bridge to libbpf.

```sh
git clone https://github.com/mingulov/libbpf-mojo.git ../libbpf-mojo
git -C ../libbpf-mojo checkout --detach 7431c8279f09b4bf30b898683c30e38d5c8c26b1
../libbpf-mojo/tools/inspect out/xdp_counter.bpf.o xdp_entry
```

With the default toolchain, look for this line.

```text
program=xdp_entry type=6 instructions=22
```

Type 6 means XDP. The 22 instruction slots come from the ELF file.
No packets have been counted. The demo ends here.

## How the counter works

The kernel verifier checks memory access before an eBPF program can run.
MojoBPF supports a [subset of Mojo](../../docs/supported-subset.md)
that can run without the Mojo runtime.

`counter.mojo` is a Mojo-authored XDP program that counts
invocations in entry 0 of a single-entry array map. Every path
returns `2` (`XDP_PASS`), even if lookup or update fails.
Starting at N, K sequential invocations with successful map operations
give N + K unless the 64-bit counter wraps. The read-modify-write is
not atomic; concurrent invocations can lose increments.

`counter_mutated.mojo` returns `1` instead of `2` (same counting,
different action) and `counter_slot_mutated.mojo` adds two per
invocation instead of one (same action, different count); both exist
for behavior-change proofs.

## Build

The rest of this page covers the build with the installed wheel.
You can skip it if you used the source demo above.

From the source root, follow the [installation steps](../../docs/install.md#build-the-bundled-counter)
to activate the installed CLI, build the lowerer and select a lock.
Keep the same shell. The commands below use the `lock` variable you just
checked with `mojobpf doctor --strict`. If you already built the bundled
counter, use that output and continue to the optional inspection below.

```bash
mojobpf build --manifest examples/xdp_counter/mojobpf.toml --out-dir out \
    --lockfile "$lock" &&
mojobpf inspect --object out/xdp_counter.bpf.o \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

Look for `ok`, `xdp_entry`, and the `.maps` and `.BTF` sections.

## Optional: inspect it from Mojo

The [user-space consumer](host/inspect_counter.mojo) uses
[libbpf-mojo 0.2.2](https://github.com/mingulov/libbpf-mojo/releases/tag/v0.2.2)
to open the ELF and read program metadata. It never loads a program or
attaches to an interface. The compiler does not depend on the bridge.

On x86-64-v2 Linux with glibc 2.38+, libelf, zlib and the same Mojo 1.2.0
environment, download `libbpf-mojo-0.2.2.tar.gz` from that release to
the source root. The following digest is the one in its `SHA256SUMS.txt`.

```bash
set -euo pipefail
archive=libbpf-mojo-0.2.2.tar.gz
digest=8a82c5ac9a8fdde1483980d7c04984bb6a553c64becef7c74fb8bcae79715394
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check -
mkdir -p build
work=$(mktemp -d "$PWD/build/bridge.XXXXXX")
tar -xzf "$archive" -C "$work" libbpf-mojo-0.2.2/mojo libbpf-mojo-0.2.2/lib
sdk="$work/libbpf-mojo-0.2.2"
mojo build --target-cpu x86-64-v2 -I "$sdk/mojo" \
    examples/xdp_counter/host/inspect_counter.mojo -o "$work/inspect_counter"
LD_LIBRARY_PATH="$sdk/lib" LMB_NATIVE_LIB="$sdk/lib/libbpf_mojo.so.1" \
    "$work/inspect_counter" out/xdp_counter.bpf.o
```

```text
xdp_entry: type=6 instructions=22
```

The program view holds its own reference, so the consumer can release
the original object before calling `view.info()`. Type 6 is XDP. The
22 eight-byte instruction slots in this build encode 20 operations;
two require a second slot. This pre-load count is not a packet count
or a performance measurement. A missing input returns 2. Parsing or
lookup errors return 3 with the bridge error domain and code. Exit 4
means `xdp_entry` was found but its metadata did not describe a
nonempty XDP program.

## Scope

This program only counts. It does not read packet bytes. To count by
protocol, see the [protocol counter](../protocol_counter/README.md).
