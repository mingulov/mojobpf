<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF

MojoBPF compiles a subset of Mojo into standard Linux eBPF ELF
objects for unmodified libbpf and bpftool. The program logic stays
in Mojo. A Python driver checks the project and toolchain, and an
LLVM adapter lowers the Mojo compiler's IR for BPF.

**[1.0.2 (Beta)](https://github.com/mingulov/mojobpf/releases/tag/v1.0.2)**
ships a CLI, SDK 1.8 and [12 examples](examples/). The release
includes a wheel, a source archive, checksums and SBOMs. The wheel
doesn't bundle Mojo, LLVM or the native lowering tool.

This tree is the **unreleased 1.0.3 candidate**. See its
[developer-build results and remaining gates](docs/evidence-1.0.3.md);
the published 1.0.2 support record is unchanged.

## Start with a counter

From **this source tree** (or its unpacked source distribution), install
[Pixi](https://pixi.sh/latest/installation/) on x86-64 Linux, then run:

```sh
sh quickstart/counter
```

Pixi provisions Mojo 1.2.0, its standard library, LLVM, C/C++, binutils,
CMake and Ninja. The command builds the native lowerer locally, compiles
the Mojo source and inspects the actual object. Look for
`ELF inspection OK:` followed by the path to `out/xdp_counter.bpf.o`,
the reported helper IDs `1, 2` and `out/xdp_counter.evidence.json`.
No root, system compiler, bpftool, kernel headers or KVM is required.
It never loads the program. This command is not in the published 1.0.2 archive.

Now edit the program and build again, reusing the toolchain:

```sh
cp -r examples/xdp_counter my-counter
sed -i 's/old + 1/old + 2/' my-counter/counter.mojo
sh quickstart/counter --manifest my-counter/mojobpf.toml --out-dir out/mine
```

Compare the two printed object digests. Relative paths start in your
current directory; an existing checkout of another project isn't needed.
See the [portable toolchain notes](docs/install.md#portable-source-build)
for prerequisites, offline use and troubleshooting.

The [XDP counter](examples/xdp_counter/counter.mojo) increments
entry 0 of an array map and returns `XDP_PASS` (2). It counts
invocations without reading packet bytes. Here's the Mojo entry
point:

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

With just Python 3.11+ on x86-64 Linux, read and validate the
[project manifest](examples/xdp_counter/mojobpf.toml):

```bash
git clone --branch v1.0.2 --depth 1 https://github.com/mingulov/mojobpf.git
cd mojobpf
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

This checks the declaration and source path. It doesn't compile
or load anything.

* **Build and inspect** the [bundled counter](docs/install.md#build-the-bundled-counter)
  after [installing the wheel](docs/install.md#install). You'll
  need Mojo 1.2.0 via Pixi, LLVM 22.1.8, CMake, C/C++ and
  `bpftool`. No root, guest or network interface is needed to
  compile and inspect the object.
* **Open the ELF from Mojo** with the
  [optional host example](examples/xdp_counter/README.md#optional-inspect-it-from-mojo).
  It uses [libbpf-mojo](https://github.com/mingulov/libbpf-mojo/releases/tag/v0.2.2),
  a separate user-space library. Neither project requires the other.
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

First-party material uses **Apache-2.0 WITH LLVM-exception**; see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Dependencies and user-authored BPF programs retain their own licensing. An ELF license declaration must accurately reflect its program and must not be changed automatically to gain kernel API access.

MojoBPF is an independent open-source project and is not affiliated with or endorsed by Modular, Inc.

MAX® and Mojo® are trademarks of Modular, Inc. used under license. Attribution follows [Modular's policy](https://www.modular.com/legal/trademark).
