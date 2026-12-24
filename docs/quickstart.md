<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF quickstart

You write a small XDP program that counts packets, build it, load it into a
kernel in a virtual machine and read the count. Nothing is loaded into your
own kernel. To only build an example, run `sh quickstart/counter` from the
source root; see [portable source build](install.md#portable-source-build).

Steps 1 to 6 need no root. Paste every command into one shell. The project's
CI runs the commands of this page on Ubuntu 24.04. Paths, versions, times and
hashes differ on your machine; `<work>` stands for the directory of step 2 and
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
build/wheel-env/bin/python -m pip install "setuptools==84.2.1"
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

## 3. Check the tools

```bash
mojobpf doctor
```

Every tool should read `present`. A line that starts with
`note: a build will fail` says what to install or set. Plain `doctor`
only reports; `mojobpf doctor --strict` fails when a build would fail. No
kernel test runner is needed up to step 6.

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
entry = "count_packets"
program_type = "xdp"
section = "xdp"
```

`counter.mojo` (the first line, the license, is required):

```mojo
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count the frames that arrive, and pass every one.

from mojobpf.maps import ArrayMap
from mojobpf.packet import XDP_PASS

comptime packets = ArrayMap["packets", UInt64, 1]


@export
def count_packets(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var total = packets.lookup(0)
    if total:
        total.add(1)
    return XDP_PASS
```

The line with `comptime` declares a map: an array named `packets` with one
`UInt64`. `lookup` can find nothing, so the program tests the result. `add`
is atomic.

In this same directory, pin the tools on your `PATH`:

```bash
mojobpf lock
```

It records the versions and hashes of your tools. It creates `toolchains.local.lock.json` for
[this machine](install.md#lockfile-for-your-machine).

## 5. Build

```bash
mojobpf build --manifest mojobpf.toml --out-dir build \
    --lockfile toolchains.local.lock.json
```

```text
built <work>/build/counter.bpf.o (3368 bytes, sha256 829d27b5...)
built <work>/build/counter.evidence.json (5231 bytes, sha256 f480bb17...)
```

The directory holds the object and a
[file that records how it was built](artifact-format.md): your sources, the
tools with their hashes, the lock file and the environment.

## 6. Inspect

```bash
mojobpf inspect --object build/counter.bpf.o \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

```text
object build/counter.bpf.o (profile linux-bpfel-v3): ok
...
observation: defined functions: count_packets
observation: map metadata: .maps present: True, .BTF present: True
observation: helper IDs observed: 1
```

The object has the XDP function, the map and one helper call (1 is map
lookup). This does not show that a kernel accepts it.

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
object: build/counter.bpf.o (sha256 829d27b5d7194996)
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

## 8. Run it and count packets

`verify` only loads and unloads. This step runs the counter on a packet of 64
zero bytes, again in a virtual machine, and reads the map.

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
bpftool -j map dump name packets
echo "== run x5 =="
bpftool prog run pinned /sys/fs/bpf/qs-counter data_in test-run/pkt.bin data_out test-run/out.bin repeat 5
echo "== map after x5 =="
bpftool -j map dump name packets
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

Return value 2 is `XDP_PASS`. The count is 3 after three runs and 8 after
five more.

To go on, read the [SDK](sdk.md) and the
[examples](../examples/). The [protocol counter](../examples/protocol_counter/README.md)
uses a hash map with a struct value.

## What can go wrong

* `MBPF104`: `build` needs `--lockfile`. Write the file with `mojobpf lock`
  (step 4).
* `MBPF102`: a tool differs from the lock file. After an update on purpose,
  run `mojobpf lock --force`.
* `MBPF707`: a source file has no `SPDX-License-Identifier` line.
* `MBPF103` at `tool:opt`: set `MOJOBPF_OPT` to the `opt` of LLVM 22.1.8.
* `MBPF219`: `mojobpf-lower` is missing; see step 1.
* `verify --kernel` says what to install or change when vng, QEMU or a
  readable kernel image is missing (exit 2). Exit 3 means that the guest did
  not start or lacks BTF or `bpftool`. When the kernel refuses the program,
  the output starts with the reason and what to change (exit 5, `MBPF502`);
  see [load and verifier](diagnostics.md#load-and-verifier-mbpf5xx).
