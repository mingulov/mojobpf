<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF

MojoBPF lets you write eBPF programs for the Linux kernel in Mojo.
It compiles a [small subset of Mojo](docs/supported-subset.md) into
standard eBPF ELF objects that libbpf and bpftool can open.
The [12 examples](examples/) include XDP, tracepoints and socket filters.

**[MojoBPF 1.0.3 Beta](https://github.com/mingulov/mojobpf/tree/v1.0.3)**
is available as a Git tag. Start here to build and inspect an XDP counter
from source. See the [build results](docs/evidence-1.0.3.md) and
[release notes](docs/release-notes-1.0.3.md) for the scope of this preview.

## Try the XDP counter

Use Linux on an x86-64-v3 CPU with glibc 2.34 or later,
[Pixi](https://pixi.sh/latest/installation/) and about 6 GiB of free
disk space. The first run downloads the toolchain.
If you already have the source, run just the last command from its root.

```sh
git clone --depth 1 --branch v1.0.3 https://github.com/mingulov/mojobpf.git
cd mojobpf
sh quickstart/counter
```

Look for `ELF inspection OK` and helper IDs `1, 2`. The build writes
`out/xdp_counter.bpf.o` and `out/xdp_counter.evidence.json`.
It does not load the program into the kernel or attach it to an interface.
You do not need root, KVM, bpftool or a system compiler.

To try a change, double the increment in a copy and build it again.

```sh
cp -r examples/xdp_counter my-counter
sed -i 's/old + 1/old + 2/' my-counter/counter.mojo
sh quickstart/counter --manifest my-counter/mojobpf.toml --out-dir out/mine
```

Compare the two printed SHA-256 values. The object changes with the source.
See the [portable toolchain notes](docs/install.md#portable-source-build)
for prerequisites, offline use and troubleshooting.

## What runs where

The eBPF program and SDK are written in Mojo. Much of the build tooling
is Python, including the CLI, project checks, build steps and ELF inspection.
A C++ adapter prepares the Mojo compiler's LLVM IR for LLVM's BPF backend.
The resulting eBPF program needs no Python runtime.

The [XDP counter](examples/xdp_counter/counter.mojo) increments
entry 0 of an array map and returns `XDP_PASS` (2). It counts
invocations without reading packet bytes. The update is not atomic,
so concurrent calls can lose increments.

```mojo
@export
def xdp_entry(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var key = key_slot()
    var found = bpf_map_lookup(MapHandle.load().addr, key)
    if found.is_null():
        return Int32(2)
    var slot = value_slot()
    var old = found.unsafe_value_ptr()[unsafe_offset=0]
    slot[unsafe_offset=0] = old + 1
    var key2 = key_slot()
    _ = bpf_map_update(MapHandle.load().addr, key2, slot, Int64(BPF_ANY))
    return Int32(2)
```

## Open the same object from Mojo

[libbpf-mojo](https://github.com/mingulov/libbpf-mojo) is a separate
user-space library. It calls libbpf through a small C bridge.
Install the [bridge prerequisites](https://github.com/mingulov/libbpf-mojo/blob/69eac105dd8a625877bce8ee74e5b486147114d7/docs/build.md#passive-inspection)
and run these commands from the MojoBPF directory after the first build.

```sh
git clone https://github.com/mingulov/libbpf-mojo.git ../libbpf-mojo
git -C ../libbpf-mojo checkout --detach 69eac105dd8a625877bce8ee74e5b486147114d7
../libbpf-mojo/tools/inspect out/xdp_counter.bpf.o xdp_entry
```

```text
program=xdp_entry type=6 instructions=22
```

Type 6 means XDP. The count is the number of instruction slots in this
object. This step only reads the ELF. You can use either project on its own.

## Read a manifest with Python

From the MojoBPF source root, use Python 3.11+ on x86-64 Linux to check the
[project manifest](examples/xdp_counter/mojobpf.toml) without a compiler.

```bash
PYTHONPATH=src python3 - <<'PY'
from mojobpf import parse_manifest

project = parse_manifest("examples/xdp_counter/mojobpf.toml")
fn, m = project.programs[0], project.maps[0]
print(f"{fn.source}:{fn.entry} -> {fn.section} ({project.target.profile})")
print(f"{m.name}: {m.map_type}[{m.max_entries}] of {m.value_type}")
PY
```

```text
counter.mojo:xdp_entry -> xdp (linux-bpfel-v3)
mojobpf_map0: array[1] of u64
```

## Published 1.0.2 Beta packages

The [1.0.2 release](https://github.com/mingulov/mojobpf/releases/tag/v1.0.2)
includes a wheel, source archive, checksums and SBOMs. Its wheel contains
the CLI and SDK 1.8. The source quickstart above first appeared in 1.0.3.

* **Build and inspect** the [bundled counter](docs/install.md#build-the-bundled-counter)
  after [installing the wheel](docs/install.md#install). You will
  need Mojo 1.2.0 via Pixi, LLVM 22.1.8, CMake, C/C++ and
  `bpftool`. No root, guest or network interface is needed to
  compile and inspect the object.
* **Use the earlier libbpf-mojo 0.2.2 bundle** with the
  [optional host example](examples/xdp_counter/README.md#optional-inspect-it-from-mojo).
* **Write your own** with the [quickstart](docs/quickstart.md).
  Stop at step 6 for host-only work. The optional load and packet
  tests run in a disposable guest.
* **Explore without a compiler** by
  [decoding a synthetic event](docs/install.md#try-the-decoder-without-a-compiler)
  with the installed wheel.

## What 1.0.2 supports

* Stable profiles: `linux-bpfel-v3` (base) and
  `linux-bpfel-v3-hash`.
* Preview profiles, tested without a stability promise:
  `-core`, `-lru`, `-net`, `-reserve`, `-subprog` and `-uprobe`.
  Per-CPU-hash maps are not admitted.
* Examples cover XDP, tracepoints, socket filters, TC classifiers
  and uprobes. See the [SDK](docs/sdk.md), [supported language
  subset](docs/supported-subset.md) and
  [compatibility table](docs/compatibility.md) for the exact
  limits on programs, maps and helpers.

The [release evidence](docs/evidence-1.0.2.md) records 28 suites
on five exact x86-64 KVM guest builds (140/140). The
[1.0.2 release notes](docs/release-notes-1.0.2.md) explain why
this release carries forward the 1.0.1 guest results. This is
not a claim about other kernels, hardware or performance.

## Contributing

Read the [contribution requirements](AGENTS.md) and
[host test setup](docs/install.md#run-the-test-lanes). For the
pipeline and its [limits](docs/architecture.md#explicit-non-claims),
see [architecture](docs/architecture.md), [artifact format](docs/artifact-format.md),
[diagnostics](docs/diagnostics.md) and [licensing](docs/licensing.md).

First-party material uses **Apache-2.0 WITH LLVM-exception**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Dependencies and user-authored BPF programs retain their own licensing. An ELF license declaration must accurately reflect its program and must not be changed automatically to gain kernel API access.

MojoBPF is an independent open-source project and is not affiliated with or endorsed by Modular, Inc.

MAX® and Mojo® are trademarks of Modular, Inc. used under license. Attribution follows [Modular's policy](https://www.modular.com/legal/trademark).
