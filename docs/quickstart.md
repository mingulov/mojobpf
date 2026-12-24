<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF quickstart

**First time here?** From this checkout or unpacked source archive run
`sh quickstart/counter`. [Portable source build](install.md#portable-source-build)
explains it. This page goes further: you write the project yourself,
load it into a kernel and count packets.

**Steps 1 to 6 run unprivileged on the host** and stop at the object
and its evidence file. Steps 7 and 8 load the object in a disposable
virtual machine. Nothing is loaded into your own kernel.

You can paste every command as it stands. The project's CI runs the
commands of this page on Ubuntu 24.04 for every change. The sample
output is from such a run. Paths, versions and hashes can differ on your
machine; `<work>` stands for the working directory of step 2 and
`<source>` for the source directory.

## Prerequisites

* x86-64 Linux, Python 3.11 or later with `venv`, `curl`, and
  [Pixi](https://pixi.sh/latest/installation/) 0.83.0 or later.
  Pixi supplies Mojo, LLVM, CMake and a C++ compiler.
* `bpftool`. This installs the tested version, 7.6.0:

```bash
curl -fsSL --retry 3 -o /tmp/bpftool-v7.6.0-amd64.tar.gz \
    https://github.com/libbpf/bpftool/releases/download/v7.6.0/bpftool-v7.6.0-amd64.tar.gz
echo "51ffd3dd4f46fdc46736433a971e828dc70835c6b18ad20cabffd10abcf00358  /tmp/bpftool-v7.6.0-amd64.tar.gz" | sha256sum -c -
tar -xzf /tmp/bpftool-v7.6.0-amd64.tar.gz -C /tmp bpftool
sudo install -m 755 /tmp/bpftool /usr/local/bin/bpftool
```

* **For steps 7 and 8 only:** virtme-ng and QEMU from your distribution.
  See [step 7](#7-load-in-a-disposable-guest).

## 1. Build the wheel and the lowering

Start in a fresh [source directory](install.md#obtain) and keep the
same shell to the end. A separate environment holds the build backend:

```bash
src="$PWD"
python3 -m venv build/wheel-env
build/wheel-env/bin/python -m pip install "setuptools==80.10.2"
build/wheel-env/bin/python -m pip wheel . --no-index --no-deps --no-build-isolation -w dist
```

The hash of the wheel differs in every build. To compare your build with
a published wheel, [compare the files inside](install.md#build-the-wheel-from-source-instead).

A build also needs the `mojobpf-lower` binary, which the wheel does not
contain. Build it once from the same source directory:

```bash
pixi install --frozen --manifest-path quickstart/pixi.toml
pixi run --frozen --manifest-path quickstart/pixi.toml \
    cmake -S compiler -B build/lower -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
pixi run --frozen --manifest-path quickstart/pixi.toml \
    cmake --build build/lower --target mojobpf-lower --parallel 2
export MOJOBPF_LOWER="$src/build/lower/mojobpf-lower"
"$MOJOBPF_LOWER" --version
```

```text
LLVM (http://llvm.org/):
  LLVM version 22.1.8
  Optimized build.
```

To use your system's LLVM instead, see
[installation](install.md#build-the-lowering-mojobpf-lower).

## 2. Install into a fresh environment

Create a new working directory. Put the installed command and the
compilers on `PATH`. Mojo needs `MODULAR_HOME` to find `std`.

```bash
tools="$src/quickstart/.pixi/envs/default"
qs=$(mktemp -d)
cd "$qs"
python3 -m venv .venv
.venv/bin/python -m pip install --no-index "$src"/dist/mojobpf-*-py3-none-any.whl
export PATH="$PWD/.venv/bin:$tools/bin:$PATH"
export MODULAR_HOME="$tools/share/max"
mojobpf --version
```

## 3. Check the toolchain

```bash
mojobpf doctor
```

```text
mojobpf doctor
informational discovery only: pins are qualified by check/build with --lockfile, never here
exit 0 does not mean ready: pass --strict to gate on this report
mojobpf 1.0.3 (sdk 1.9) at <work>/.venv/lib/python3.12/site-packages/mojobpf
platform: linux/x86_64
tool mojo: present Mojo 1.2.0 (2016d0cd) at <source>/quickstart/.pixi/envs/default/bin/mojo
tool llc: present LLVM version 22.1.8 at <source>/quickstart/.pixi/envs/default/bin/llc
tool bpftool: present bpftool v7.6.0 at /usr/local/bin/bpftool
tool python: present 3.12.3 at /usr/bin/python3.12
tool mojobpf-lower: present LLVM version 22.1.8 at <source>/build/lower/mojobpf-lower (sha256 43c5a806074f723ea2975a82b4ded8c4e15e5c76c7ed9f420d16fdad6c2ea238)
tool opt: present LLVM version 22.1.8 at <source>/quickstart/.pixi/envs/default/bin/opt (sha256 a2731e49c8d78f5253170dd5be8f5a9884acd26d663f6a7a635227cca82ea883)
target candidates: linux-bpfel-v3, linux-bpfel-v3-core (preview), linux-bpfel-v3-hash, linux-bpfel-v3-lru (preview), linux-bpfel-v3-net (preview), linux-bpfel-v3-reserve (preview), linux-bpfel-v3-subprog (preview), linux-bpfel-v3-uprobe (preview)
kernel tests: no runner on PATH (compile-only work is unaffected)
```

Plain `doctor` is informational; its exit code does not establish
readiness. Every tool should read `present`. A line that starts with
`note: a build will fail` says what to install or set. A missing kernel-test
runner is fine through step 6. The candidate list names every admitted
profile with its tier; see [compatibility](compatibility.md).

## 4. Write the counter project

`mojobpf.toml`:

```toml
schema_version = 1

[project]
name = "quickstart-counter"

[target]
profile = "linux-bpfel-v3"
core = false

[artifact]
name = "counter"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "counter.mojo"
entry = "xdp_entry"
program_type = "xdp"
section = "xdp"

[[maps]]
name = "mojobpf_map0"
map_type = "array"
key_type = "u32"
value_type = "u64"
max_entries = 1
```

`counter.mojo` (the SPDX header is required: builds refuse
sources without one):

```mojo
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# XDP invocation counter written in Mojo.
#
# Behavior: add one to entry 0 of the single-entry array map on
# every invocation and return XDP_PASS (2). On a lookup miss,
# return XDP_PASS without touching the map (an in-range array
# lookup never misses; the check satisfies the kernel verifier).

from mojobpf.helpers import bpf_map_lookup, bpf_map_update
from mojobpf.maps import BPF_ANY, MapHandle, key_slot, value_slot


@export
def xdp_entry(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var key = key_slot()
    var found = bpf_map_lookup(MapHandle.load().addr, key)
    if found.is_null():
        return Int32(2)
    var slot = value_slot()
    var old = found.unsafe_value_ptr()[unsafe_offset=0]
    slot[unsafe_offset=0] = old + 1
    var keyb = key_slot()
    _ = bpf_map_update(MapHandle.load().addr, keyb, slot, Int64(BPF_ANY))
    return Int32(2)
```

In this same directory, pin the tools on your `PATH`:

```bash
mojobpf lock
```

It creates `toolchains.local.lock.json` for
[this machine](install.md#lockfile-for-your-machine). Leave the source
tree's release lock unchanged.

## 5. Build

```bash
mojobpf build --manifest mojobpf.toml --out-dir build \
    --lockfile toolchains.local.lock.json
```

```text
built <work>/build/counter.bpf.o (3480 bytes, sha256 b74df864b37aaf41b1f7628b36859fe035e27cff7bf853f1e325ce9b6dae946e)
built <work>/build/counter.evidence.json (5389 bytes, sha256 4e88535a4c95de6c262af77da0c3f3e0b3f24e131b18d069c546094e4fba0c63)
```

The directory holds the object and its [evidence sidecar](artifact-format.md).
The evidence records the exact inputs: your sources, the tools with
their versions and hashes, the lock and the environment.

## 6. Inspect

```bash
mojobpf inspect --object build/counter.bpf.o \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

```text
object build/counter.bpf.o (profile linux-bpfel-v3): ok
observation: sections in order: , .strtab, .text, xdp, .relxdp, license, .maps, .debug_abbrev, .debug_info, .rel.debug_info, .debug_str, .debug_pubnames, .rel.debug_pubnames, .debug_pubtypes, .rel.debug_pubtypes, .BTF, .rel.BTF, .eh_frame, .rel.eh_frame, .debug_line, .symtab
observation section:license: license payload: b'Apache-2.0 WITH LLVM-exception\x00'
observation: empty executable sections: .text
observation: defined functions: xdp_entry
observation: map metadata: .maps present: True, .BTF present: True
observation: helper IDs observed: 1, 2
observation: call instructions: 2
```

**Host-only stopping point.** The object has the expected XDP
function, map metadata and helper calls. This does not establish
kernel acceptance or packet-counting behavior.

## 7. Load in a disposable guest

The guest needs virtme-ng, QEMU and a kernel image that you can read.
Ubuntu and Debian let only root read the image. On those systems run:

```bash
sudo apt-get update
sudo apt-get install -y virtme-ng qemu-system-x86
sudo chmod a+r "/boot/vmlinuz-$(uname -r)"
```

Debian 12 and Ubuntu 22.04 have no virtme-ng package. There, leave it out
of the `apt-get` command and install it from PyPI: run
`python3 -m venv ~/vng`, then `~/vng/bin/pip install virtme-ng`, then
`export PATH="$HOME/vng/bin:$PATH"`.

On Fedora, `sudo dnf install virtme-ng qemu-system-x86-core` is enough.
A kernel update brings a new image, so repeat the `chmod` after one.

```bash
mojobpf verify --kernel --object build/counter.bpf.o
```

```text
mojobpf-verify-kernel: status=pass stage=done
object: build/counter.bpf.o (sha256 b74df864b37aaf41)
ran on: virtme-ng 1.22 with QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20) (kvm), kernel 7.0.0-1020-azure; your own tools, pins not enforced
guest: kernel=7.0.0-1020-azure btf=present prog_type=xdp supported=True
load: attempted=True exit=0
unload: attempted=True pin_absent=True
staging: <tmpdir> (kept=False)
guest commands: load/unload only; no attach, no test-run
```

The object loaded with unmodified `bpftool` and libbpf in a virtual
machine that runs your own kernel, and unloaded cleanly. Nothing was
attached to an interface, and nothing was loaded on the host.

The line `ran on` names the tools, the accelerator and the kernel.

* The command uses KVM when you can open `/dev/kvm`, and slower
  emulation (`tcg`) when you cannot. To get KVM, run
  `sudo usermod -aG kvm "$USER"` and log in again. `--accelerator`
  chooses one of the two.
* `--release v6.12` loads the object in Linux 6.12 instead. virtme-ng
  downloads that kernel from Ubuntu's archive, once, and needs `dpkg`.
  The first run can take minutes; on a slow connection, add
  `--timeout 1800`. `MOJOBPF_VNG_RELEASE=v6.12` selects the kernel for
  every run.
* `--kernels-lock LOCK` accepts only the vng and QEMU that a lock file
  pins, and only a release that it lists. It prints the kernel that the
  lock expects and the one that booted, but does not compare them. The
  project's own tests use `ci/kernels.lock.json`.

## 8. Run it: packet counting

`verify` proves load and unload. This step runs the counter with real
packet data, again only in a guest, and reads the map.

```bash
mkdir -p test-run
cat > test-run/run.sh <<'EOF'
set -e
export PATH="/usr/local/bin:$PATH"
cd "$1"
head -c 64 /dev/zero > test-run/pkt.bin
echo "== load =="
bpftool prog load build/counter.bpf.o /sys/fs/bpf/qs-counter type xdp
echo "== run x3 =="
bpftool prog run pinned /sys/fs/bpf/qs-counter data_in test-run/pkt.bin data_out test-run/out.bin repeat 3
echo "== map after x3 =="
bpftool -j map dump name mojobpf_map0
echo "== run x5 =="
bpftool prog run pinned /sys/fs/bpf/qs-counter data_in test-run/pkt.bin data_out test-run/out.bin repeat 5
echo "== map after x5 =="
bpftool -j map dump name mojobpf_map0
echo "== unload =="
rm /sys/fs/bpf/qs-counter
EOF
vng --run "$(uname -r)" --user root --rwdir "$PWD" \
    --exec "bash $PWD/test-run/run.sh $PWD"
```

```text
== load ==
libbpf: elf: skipping unrecognized data section(17) .eh_frame
libbpf: elf: skipping relo section(18) .rel.eh_frame for section(17) .eh_frame
== run x3 ==
Return value: 2, duration (average): 457ns
== map after x3 ==
[{"key":["0x00","0x00","0x00","0x00"],"value":["0x03","0x00","0x00","0x00","0x00","0x00","0x00","0x00"],"formatted":{"key":0,"value":3}}]
== run x5 ==
Return value: 2, duration (average): 212ns
== map after x5 ==
[{"key":["0x00","0x00","0x00","0x00"],"value":["0x08","0x00","0x00","0x00","0x00","0x00","0x00","0x00"],"formatted":{"key":0,"value":8}}]
== unload ==
```

Return value 2 is `XDP_PASS`. Map entry 0 reads 3 after three runs and
8 after five more: the counter grows by exactly the repeat count. The
durations vary.

## What can go wrong

* `mojobpf build` without `--lockfile` fails with `MBPF104`:
  locked builds require lockfile validation. Write the
  lockfile as in step 4, including the adapter record: a
  lockfile without one fails the packaged default build
  with `MBPF104` as well.
* A source without an SPDX header fails with `MBPF707`: add
  the header line (see step 4).
* `MBPF103` at `tool:opt`: a build runs the `opt` in the directory
  that `llvm-config --bindir` prints. For a nonstandard installation,
  set `MOJOBPF_OPT` to the absolute path of the matching LLVM 22.1.8
  `opt` executable. `mojobpf doctor --strict` finds this before a build.
* `mojobpf build` without a lowering binary fails with
  `MBPF219`: build `mojobpf-lower` and export `MOJOBPF_LOWER`
  (see step 1).
* `mojobpf verify --kernel` says what to install or change when vng,
  QEMU or a readable kernel image is missing (exit 2). A guest that did
  not start, or that lacks BTF or `bpftool`, exits 3. Neither is a
  pass. When the kernel refuses the program, the output starts with the
  kernel's reason and what to change (exit 5, `MBPF502`). When `bpftool`
  cannot load the object for another reason, the output ends with its log
  (exit 5, `MBPF501`). See [load and verifier](diagnostics.md#load-and-verifier-mbpf5xx).
