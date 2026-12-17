<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF quickstart

**First time here?** From this checkout or unpacked source archive run
`sh quickstart/counter`. [Portable source build](install.md#portable-source-build)
uses a project-local compiler; the instructions below describe the
separate historical wheel and release environment.

Build a Mojo XDP counter into a standard BPF object, then inspect
the result. **Steps 1–6 run unprivileged on the host** and stop at
the object and its evidence file. Only steps 7–8 use a disposable
guest. To try the included example instead of writing two files,
[install the wheel](install.md#install) and
[build the bundled counter](install.md#build-the-bundled-counter).

The transcripts below are from the 1.0.2 reference run. `<qs>`
stands for its working directory. Paths, Python versions, wheel
container hashes and evidence hashes can differ. The release
[compatibility table](compatibility.md) lists the toolchain and
exact guest builds used for qualification.

## Prerequisites

* x86-64 Linux, Python 3.11+ with `venv` and `pip`, and Pixi.
* A C compiler, a C++17 compiler, CMake 3.20+, Make or Ninja and the LLVM
  **22.1.8** development files, `llvm-config`, `opt` and
  BPF-enabled `llc` (see [requirements](install.md#requirements)).
* `bpftool` on `PATH` for toolchain admission, even without
  kernel tests. The release used `bpftool` 7.6.0 with libbpf 1.6.
* **Optional, guest steps only:** `vng` (virtme-ng) with a cached
  guest image and the matching runner setup. Step 8 requires KVM.

## 1. Build the wheel

Start in a fresh [source directory](install.md#obtain) and keep the
same shell through step 6. Set up a separate build environment so
`--no-build-isolation` has the release backend available:

```bash
src="$PWD"
python3 -m venv build/wheel-env
build/wheel-env/bin/python -m pip install "setuptools==80.10.2"
build/wheel-env/bin/python -m pip wheel . --no-index --no-deps --no-build-isolation -w dist
```

```text
  Building wheel for mojobpf (pyproject.toml): finished with status 'done'
  Created wheel for mojobpf: filename=mojobpf-1.0.2-py3-none-any.whl size=520244 sha256=15d17a35fac3615196a5099044ffed15c936509b565176dbec8bfdf1691fec7e
Successfully built mojobpf
```

Compare the [extracted contents](checksums-1.0.2.md), not the zip
metadata, for a local rebuild of the release sources. For the
published wheel, check the release's `SHA256SUMS` instead.

The counter lowers through the parsed route, which needs the
`mojobpf-lower` binary (not shipped in the wheel). Build it
once from the same source directory (prerequisites and detail:
[installation](install.md#build-the-lowering-mojobpf-lower)):

```bash
pixi install --frozen
cmake -S compiler -B build/lower -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build/lower --parallel 2
export MOJOBPF_LOWER="$src/build/lower/mojobpf-lower"
"$MOJOBPF_LOWER" --version
```

```text
LLVM (http://llvm.org/):
  LLVM version 22.1.8
  Optimized build.
```

(CMake's own configure output is elided; only the version
check is transcribed.) Keep `MOJOBPF_LOWER` exported for
step 5 — without a lowering binary the build stops with
`MBPF219`.

## 2. Install into a fresh environment

Create a new working directory and activate both the installed CLI
and the pinned Mojo 1.2.0 compiler. `pixi install` alone doesn't
change your shell. Mojo needs `MODULAR_HOME` to locate `std`.

```bash
qs=$(mktemp -d)
cd "$qs"
python3 -m venv .venv
.venv/bin/python -m pip install --no-index "$src/dist/mojobpf-1.0.2-py3-none-any.whl"
export PATH="$PWD/.venv/bin:$src/.pixi/envs/default/bin:$PATH"
export MODULAR_HOME="$src/.pixi/envs/default/share/max"
```

```text
Installing collected packages: mojobpf
Successfully installed mojobpf-1.0.2
```

## 3. Check the toolchain

```bash
mojobpf doctor
```

```text
mojobpf doctor
informational discovery only: pins are qualified by check/build with --lockfile, never here
exit 0 does not mean ready: pass --strict to gate on this report
mojobpf 1.0.2 (sdk 1.8) at <qs>/.venv/lib64/python3.14/site-packages/mojobpf
platform: linux/x86_64
tool mojo: present Mojo 1.2.0 (2016d0cd) at <mojo-on-PATH>
tool llc: present LLVM (http://llvm.org/): at <llc-on-PATH>
tool bpftool: present bpftool v7.6.0 at <bpftool-on-PATH>
tool python: present 3.14.8 at <resolved-python-on-PATH>
target candidates: linux-bpfel-v3, linux-bpfel-v3-core (preview), linux-bpfel-v3-hash, linux-bpfel-v3-lru (preview), linux-bpfel-v3-net (preview), linux-bpfel-v3-reserve (preview), linux-bpfel-v3-subprog (preview), linux-bpfel-v3-uprobe (preview)
kernel tests: runner available at <vng-on-PATH>
```

Plain `doctor` is informational; its exit code does not establish
readiness. Mojo, `llc` and `bpftool` should all read `present`. A
missing kernel-test runner is fine through step 6. The
candidate list names every admitted profile with its tier:
two are stable, six are preview. `linux-bpfel-v3-percpu-hash`
is refused at the admission layer; its kernel suite stays
in-tree as a refusal guard (see
[compatibility](compatibility.md)).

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

In this same directory, run the
[local lockfile recipe](install.md#lockfile-for-your-machine)
once. It creates `toolchains.local.lock.json` for this environment
and checks its tool pins. Do not overwrite the source tree's
release lock.

## 5. Build

```bash
mojobpf build --manifest mojobpf.toml --out-dir build \
    --lockfile toolchains.local.lock.json
```

```text
built <qs>/build/counter.bpf.o (3480 bytes, sha256 b74df864b37aaf41b1f7628b36859fe035e27cff7bf853f1e325ce9b6dae946e)
built <qs>/build/counter.evidence.json (4800 bytes, sha256 48ebae7ff2a3fe93a97dd8891649840e320e20a6e135706c679f8281b11891ec)
```

The directory holds the object and its [evidence sidecar](artifact-format.md).
The object hash above is the reference for these exact sources with
Mojo 1.2.0 (`2016d0cd`) and LLVM 22.1.8 on the qualified host.
The evidence file records the exact inputs, including the lock
and environment. Its hash is illustrative, not a comparison target.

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

The remaining steps are optional. In the reference commands,
substitute your actual source and working directories for
`<sourcedir>` and `<qs>` before running them.

```bash
mojobpf verify --kernel --object build/counter.bpf.o \
    --kernels-lock <sourcedir>/ci/kernels.lock.json
```

(The kernels lock travels with the source tree the wheel was
built from, not in the wheel; point at that file.)

```text
mojobpf-verify-kernel: status=pass stage=done
object: build/counter.bpf.o (sha256 b74df864b37aaf41)
lane: v6.12-tcg (release v6.12/tcg, expected kernel 6.12.0-061200-generic)
guest: kernel=6.12.0-061200-generic btf=present prog_type=xdp supported=True
load: attempted=True exit=0
unload: attempted=True pin_absent=True
staging: <tmpdir> (kept=False)
guest commands: load/unload only; no attach, no test-run
```

The object loaded under unmodified `bpftool`/libbpf inside a
disposable guest and unloaded cleanly: nothing was attached to
any interface, and nothing ran on the host. Exit code 0. The
reference transcript uses the named `v6.12-tcg` fallback lane;
the pinned x86-64 lanes boot with KVM hardware acceleration
(see [compatibility](compatibility.md)).

On a KVM host the same command with `--accelerator kvm`
uses the `v6.12-kvm` lane:

```bash
mojobpf verify --kernel --accelerator kvm --object build/counter.bpf.o \
    --kernels-lock <sourcedir>/ci/kernels.lock.json
```

```text
mojobpf-verify-kernel: status=pass stage=done
object: build/counter.bpf.o (sha256 b74df864b37aaf41)
lane: v6.12-kvm (release v6.12/kvm, expected kernel 6.12.0-061200-generic)
guest: kernel=6.12.0-061200-generic btf=present prog_type=xdp supported=True
load: attempted=True exit=0
unload: attempted=True pin_absent=True
staging: <tmpdir> (kept=False)
guest commands: load/unload only; no attach, no test-run
```

## 8. Run it: packet counting on KVM

`verify` proves load and unload. This step runs the counter
against real packets in a KVM guest and checks the map.
From the quickstart directory, with the guest runner on
`PATH` and a lease exported (`export
MOJOBPF_TARGET_LEASE=1`):

```bash
mkdir -p test-run
cat > test-run/run.sh <<'EOF'
set -e
echo "== cpu =="
grep -m1 'model name' /proc/cpuinfo
python3 -c "open('<qs>/test-run/pkt.bin','wb').write(bytes(64))"
echo "== load =="
bpftool prog load <qs>/build/counter.bpf.o /sys/fs/bpf/qs-counter type xdp
echo "== run x3 =="
bpftool prog run pinned /sys/fs/bpf/qs-counter data_in <qs>/test-run/pkt.bin data_out <qs>/test-run/out.bin repeat 3
echo "== map after x3 =="
MAPID=$(bpftool -j map list | python3 -c "import json,sys; ms=json.load(sys.stdin); print([m['id'] for m in ms if m.get('name')=='mojobpf_map0'][0])")
bpftool -j map dump id $MAPID
echo "== run x5 =="
bpftool prog run pinned /sys/fs/bpf/qs-counter data_in <qs>/test-run/pkt.bin data_out <qs>/test-run/out.bin repeat 5
echo "== map after x5 =="
bpftool -j map dump id $MAPID
echo "== unload =="
rm /sys/fs/bpf/qs-counter
EOF
chmod +x test-run/run.sh
vng --run v6.12 --user root --rwdir <qs> \
    --exec '/bin/bash <qs>/test-run/run.sh'
```

```text
== cpu ==
model name	: Intel(R) Core(TM) i7-8565U CPU @ 1.80GHz
== load ==
libbpf: elf: skipping unrecognized data section(17) .eh_frame
libbpf: elf: skipping relo section(18) .rel.eh_frame for section(17) .eh_frame
== run x3 ==
Return value: 2, duration (average): 387ns
== map after x3 ==
[{"key":["0x00","0x00","0x00","0x00"],"value":["0x03","0x00","0x00","0x00","0x00","0x00","0x00","0x00"],"formatted":{"key":0,"value":3}}]
== run x5 ==
Return value: 2, duration (average): 267ns
== map after x5 ==
[{"key":["0x00","0x00","0x00","0x00"],"value":["0x08","0x00","0x00","0x00","0x00","0x00","0x00","0x00"],"formatted":{"key":0,"value":8}}]
== unload ==
```

Return value 2 is `XDP_PASS`; map entry 0 reads 3 after
three runs and 8 after five more — the counter increments
by exactly the repeat count. The CPU line names your
host (a QEMU CPU here would mean TCG, not KVM) and
durations vary run to run; everything else must match.
The two libbpf lines are benign loader notes — frame
sections the loader skips — kept visible so a real load
failure can never pass silently.

## What can go wrong

* `mojobpf build` without `--lockfile` fails with `MBPF104`:
  locked builds require lockfile validation. Write the
  lockfile as in step 4, including the adapter record: a
  lockfile without one fails the packaged default build
  with `MBPF104` as well.
* A source without an SPDX header fails with `MBPF707`: add
  the header line (see step 4).
* `MBPF103` at `tool:opt` can occur even after `doctor --strict`
  passes. The adapter looks for `opt` in the directory reported
  by `llvm-config --bindir`. For a nonstandard installation, set
  `MOJOBPF_OPT` to the absolute path of the matching LLVM 22.1.8
  `opt` executable.
* `mojobpf build` without a lowering binary fails with
  `MBPF219`: build `mojobpf-lower` and export `MOJOBPF_LOWER`
  (see step 1).
* `mojobpf verify --kernel` without a guest runner fails with
  a usage report (exit 2), never a pass. Loader and
  verifier failures both exit 5, classified separately
  (`MBPF501` loader, `MBPF502` verifier).
