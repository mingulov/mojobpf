<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Installing MojoBPF

MojoBPF ships as a Python wheel with the `mojobpf` command, Mojo SDK
sources and adapter scripts. **Installing the wheel does not install
the compilers.** You can try the Python decoder immediately. To build
an object, you also need the matching source tree and external tools.
Neither path loads a program or needs root.

For **[1.0.3 Beta](https://github.com/mingulov/mojobpf/tree/v1.0.3)**,
start with the [portable source build](#portable-source-build).
From the root of that tag, run `sh quickstart/counter`. Pixi supplies
Python and the compilers for this example. The wheel instructions below
use the published 1.0.2 packages.

## Obtain

Use the [v1.0.2 GitHub Release](https://github.com/mingulov/mojobpf/releases/tag/v1.0.2).
Download `mojobpf-1.0.2-py3-none-any.whl` and `SHA256SUMS`. For a
build, also download `mojobpf-1.0.2.tar.gz` or use the matching Git tag:

```bash
git clone --branch v1.0.2 --depth 1 https://github.com/mingulov/mojobpf.git
```

## Install

On x86-64 Linux, use Python 3.11 or later with `venv` and `pip`.
From the directory containing the downloaded wheel and `SHA256SUMS`,
verify the wheel and install it offline:

```bash
python3 -m venv build/install-env
source build/install-env/bin/activate
wheel=mojobpf-1.0.2-py3-none-any.whl
awk -v name="$wheel" '$2 == "dist/" name {print $1 "  " name}' SHA256SUMS | sha256sum -c - &&
    python3 -m pip install --no-index "$wheel" &&
    mojobpf --version
```

Expect `mojobpf 1.0.2 (sdk 1.8)`. The release manifest uses paths
relative to the build tree (`dist/` for the wheel), so the command
checks just that row against the file in the current directory.

### Try the decoder without a compiler

Decode one synthetic 32-byte record in the format written by the
[Mojo event example](../examples/tracepoint_events/emitter.mojo):

```bash
python3 - <<'PY'
import struct
from mojobpf.events import decode_event_record

data = struct.pack("<HHIIIQQ", 1, 32, 100, 101, 2, 7, 9000)
event = decode_event_record(data)
print(f"thread={event.tid} cpu={event.cpu} sequence={event.sequence}")
PY
```

Expected: `thread=101 cpu=2 sequence=7`. This checks the installed
decoder, not compilation or kernel behavior.

### Build the wheel from source instead

From a source checkout or unpacked source archive, use a separate
environment (`.venv` is reserved for the test lanes). The first pip
command needs access to the build backend. The rest run offline:

```bash
python3 -m venv build/install-env
source build/install-env/bin/activate
python3 -m pip install "setuptools==80.10.2"
python3 -m pip wheel . --no-index --no-deps --no-build-isolation -w dist
python3 -m pip install --no-index dist/mojobpf-*-py3-none-any.whl
```

For a comparison with the [release checksums](checksums-1.0.2.md),
build from the exact release sources with that backend version.
Compare extracted contents; wheel timestamps can change the container
hash. A later checkout's README also changes the wheel metadata.

## Verify release provenance

For a release whose notes say it was built by the attested GitHub Actions
pipeline, use [GitHub CLI](https://cli.github.com/) 2.102.0 or later (the
release workflow pins 2.108.0). Older releases use their original checksum
verification above; absence of an attestation is not a successful check.

Run this from a trusted source checkout. Replace `vX.Y.Z` and confirm the
maintainer ED25519 fingerprint
`SHA256:4SdMsG72+xOBHpyoHX9GDELA30Q9ulAlcRhBlDv/djo` independently before
trusting `docs/allowed_signers`. Authenticate `gh` for GitHub if necessary.

```bash
set -euo pipefail
repo=mingulov/mojobpf
tag=vX.Y.Z
version="${tag#v}"
git fetch https://github.com/"$repo".git "refs/tags/$tag:refs/tags/$tag"
git -c gpg.ssh.allowedSignersFile=docs/allowed_signers verify-tag "refs/tags/$tag"
commit=$(git rev-parse --verify "refs/tags/$tag^{commit}")
dl=$(mktemp -d)
gh release download "$tag" --repo "$repo" --dir "$dl"
for asset in "mojobpf-$version-py3-none-any.whl" "mojobpf-$version.tar.gz" \
    "mojobpf-$version.cyclonedx.json" "mojobpf-$version-sdist.cyclonedx.json" \
    "checksums-$version.md" "evidence-$version.md" SHA256SUMS; do
  gh attestation verify "$dl/$asset" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --signer-digest "$commit" --source-ref "refs/tags/$tag" --source-digest "$commit" \
    --deny-self-hosted-runners --predicate-type https://slsa.dev/provenance/v1
done
(cd "$dl" && sha256sum --strict --check SHA256SUMS)
```

Only the named release assets are covered, not GitHub's automatically
generated source snapshots. A valid attestation proves where the file
was built and binds its digest; it does not by itself prove behavior
or supported kernel coverage. See the attached evidence record for that.

## Requirements

To compile the [bundled counter](#build-the-bundled-counter), start
in the source directory with the install environment still active.

* The qualified build host is x86-64 Linux. The CLI refuses other
  operating systems; other Linux architectures are unproven.
* [Pixi 0.83.0](https://github.com/prefix-dev/pixi/releases/tag/v0.83.0)
  supplies Mojo 1.2.0 from `pixi.lock`, not the system tools below.
  Installing the environment does not activate your shell.
* Provide CMake 3.20+, Make or Ninja, C and C++17 compilers and
  **LLVM 22.1.8** with its development files (including `LLVMConfig.cmake`).
  If you only have Ninja, first set `export CMAKE_GENERATOR=Ninja`.
  Put `llvm-config` and BPF-enabled `llc` on `PATH`. The adapter
  also needs the matching `opt` in `llvm-config --bindir` to
  verify the compiler's IR.
* With a full release lock, `bpftool` must be on `PATH` even for a host build. MojoBPF checks
  its version and hash alongside Mojo and `llc`. The reference run
  used `bpftool` 7.6.0 with libbpf 1.6. Object inspection itself
  uses Python. See [compatibility](compatibility.md).

## Build the bundled counter

From the checkout or unpacked source root:

```bash
pixi install --frozen
pixi run --frozen build-lower
export PATH="$VIRTUAL_ENV/bin:$PWD/.pixi/envs/default/bin:$PATH"
export MODULAR_HOME="$PWD/.pixi/envs/default/share/max"
export MOJOBPF_LOWER="$PWD/build/lower/mojobpf-lower"
lock=toolchains.lock.json
mojobpf doctor --strict --lockfile "$lock"
```

The `build-lower` task builds the LLVM adapter without compiler
tests. For a custom LLVM installation, see the
[CMake instructions](#build-the-lowering-mojobpf-lower).
Keep the exports in this shell. Mojo needs `MODULAR_HOME` to find
its standard library.

If the strict check reports a tool hash mismatch (`MBPF102`),
compare the paths and versions with `mojobpf doctor` and
`llc --version`. For a deliberate local build, follow
[Lockfile for your machine](#lockfile-for-your-machine) below.
Resolve missing or broken tools (`MBPF103`) first. A missing guest
runner is fine. The strict check gates Mojo, `llc` and `bpftool`;
the build checks the lowering tool and `opt` separately.

After the strict check, verify the two build tools separately.
Both version outputs should identify LLVM 22.1.8:

```bash
"$MOJOBPF_LOWER" --version
"${MOJOBPF_OPT:-$(llvm-config --bindir)/opt}" --version
```

Then build and inspect the object:

```bash
mojobpf build --manifest examples/xdp_counter/mojobpf.toml \
    --lockfile "$lock" --out-dir out &&
mojobpf inspect --object out/xdp_counter.bpf.o \
    --source-license "Apache-2.0 WITH LLVM-exception" \
    --kernel-license "Apache-2.0 WITH LLVM-exception"
```

Look for `object out/xdp_counter.bpf.o (profile linux-bpfel-v3): ok`,
the function `xdp_entry`, and helper IDs `1, 2` (map lookup and
update). Keep `out/xdp_counter.evidence.json` with the object.
This checks compilation and object structure. The
[quickstart](quickstart.md) shows how to write the project yourself
and separates the optional guest tests.

## Build the lowering (`mojobpf-lower`)

Parsed-route builds lower Mojo-emitted LLVM IR through the
`mojobpf-lower` binary. It is not shipped in the wheel: build it
from the `compiler/` sources carried by the checkout or source
archive, with the pinned LLVM 22.1.8
(`compiler/CMakeLists.txt` requires exactly that version):

```bash
cmake -S compiler -B build/lower -DCMAKE_BUILD_TYPE=Release
cmake --build build/lower -j$(nproc)
export MOJOBPF_LOWER=$PWD/build/lower/mojobpf-lower
```

Configuration enables the test suites by default and fails
without Python 3.11+ and `pytest`; pass
`-DBUILD_TESTING=OFF` to configure a build-only tree.

If CMake cannot find LLVM on your machine, point it at the
configuration directory your LLVM install reports:

```bash
cmake -S compiler -B build/lower -DCMAKE_BUILD_TYPE=Release \
    -DLLVM_DIR="$(llvm-config --cmakedir)" -DBUILD_TESTING=OFF
```

The build also produces `mojobpf-audit-driver`, an analysis-only
helper. For the five CTest suites, use the pinned toolchain and a
Python interpreter with `pytest`. The suites also use the matching
`llvm-as` and `llvm-dis`. Enable testing explicitly:
CMake remembers `BUILD_TESTING=OFF` from the build-only task, and
plain `ctest` can exit successfully with no tests.

```bash
cmake -S compiler -B build/lower -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build/lower --parallel 2
ctest --test-dir build/lower --no-tests=error --output-on-failure
```

Without a lowering binary, builds stop at once with the exact
missing item — never a hang or a silent fallback:

```text
MBPF219 (adapter.transform/error): parsed route needs mojobpf-lower:
not on PATH and MOJOBPF_LOWER is unset;
location: <build staging>/xdp_entry.raw.ll;
remedy: build the lowering (compiler/CMakeLists.txt) and set MOJOBPF_LOWER
```

Either put `mojobpf-lower` on `PATH` or set `MOJOBPF_LOWER` to
the binary.

## Run the test lanes

Use a full Git checkout for these contributor checks. The source
archive contains the build inputs, not the complete CI test tree.
Install `bwrap` (Bubblewrap) for the unit and packaging lanes;
packaging also needs permission to create its isolated namespaces.
The unit lane's process tests read `/proc/self/task/<tid>/children`.
Some Linux hosts omit this file. Check with
`test -r /proc/self/task/$$/children` in Bash before running that lane.
Smoke and compiler tests require the release tool pins. A local
lock for an example does not change those gates.

The lane runner (`ci/test_lanes.py`) is the only gate; raw
`pytest` diverges from it and proves nothing. The lanes run
under one canonical interpreter, provisioned once per checkout:

<!-- canonical-test-env-start -->
```bash
set -euo pipefail
PYTHON_URL="https://github.com/astral-sh/python-build-standalone/releases/download/20261009/cpython-3.11.17+20261009-x86_64-unknown-linux-gnu-install_only.tar.gz"
PYTHON_SHA256="035b0ccfe7f3d38ab3ddab505290d200c6a265b95fbd5fac76c358751d6bb6a8"
curl -fsSL --retry 3 "$PYTHON_URL" -o /tmp/cpython.tar.gz
echo "$PYTHON_SHA256  /tmp/cpython.tar.gz" | sha256sum -c -
mkdir -p .venv && tar -xzf /tmp/cpython.tar.gz -C .venv
test -x .venv/python/bin/python3
.venv/python/bin/python3 -m pip install --require-hashes \
    --only-binary=:all: -r ci/canonical-test-requirements.txt
```
<!-- canonical-test-env-end -->

(The URL, archive hash, and package pins above are the same
values `.github/workflows/vm-matrix.yml` pins for CI; a
portability test keeps them identical.)

Then, from the checkout root:

```bash
pixi run build-lower   # fresh mojobpf-lower in build/lower
pixi run test-smoke    # bounded subset, about a minute
pixi run test-unit     # the full unit gate with tool supervision
pixi run test-package  # sdist + wheel proofs
pixi run test-compiler # the full compiler gate (slowest lane)
```

Each lane runs up to four test modules at once, or one per CPU on
a smaller machine. A module that writes the checkout's `build/`
directory runs alone. Options go after the task name:

```bash
pixi run test-unit --jobs 1                # one module at a time
pixi run test-compiler --shard 1/3         # one of three parts of the lane
pixi run test-package --report report.json # also save the JSON summary
```

Together, the shards of a lane run every module exactly once. A
passing shard says nothing about the others. The runner prints one
line per finished module on stderr. For a failed module it adds the
failing test IDs and the last 60 lines of output. The JSON summary on
stdout holds the same details under `failed_modules`.

`test-smoke` runs the SDK-surface, safeio, and helper modules
plus one real example build and inspect. `test-unit` runs the
same guarded lane as hosted CI. Each test task verifies the canonical
interpreter and pins before running; the toolchain environment
(Mojo, `MOJOBPF_LOWER`) comes from the task itself, so run the
lanes through these tasks rather than invoking the runner
directly.

### What the hosted checks cover

All three jobs use standard x86-64 GitHub-hosted runners. Unit tests
check sandbox refusal on Ubuntu 24.04. Compiler and package run the
sandbox on Ubuntu 22.04 and verify both the signed Ubuntu package and
the installed executable. The runner label selects an OS, not a frozen
image. Recheck unprivileged namespaces on a supported replacement before
[Ubuntu 22.04 runner retirement](https://github.com/actions/runner-images/issues/14254).

The compiler job uses the canonical test interpreter and dependencies
above. In the Git checkout, `ci/hosted_compiler.sh` verifies a pinned
Pixi archive, signed Fedora 44 tools and a private runtime before
building the lowerer. It needs unprivileged user, PID and network
namespaces. A missing input or blocked namespace fails the job.

The Python compiler tests use two Linux 6.12.118 UAPI headers checked
against the capability lock and a signed GCC 15.3.1 alongside Clang.
Ubuntu 22.04's default headers and GCC are too old for those controls.
The fixture inputs are private to the sandbox, not replacements for the
runner's files or the CMake toolchain. A synthetic file handoff checks
the test filesystem before the full suite. It never starts a guest.

The frozen Mojo configuration embeds the install prefix. CI installs it
at `/work/mojobpf/.pixi/envs/default` inside the namespace and checks a
separate exact configuration digest there. The hosted compiler lane is
reported as `compiler-hosted`; it cannot be combined with `--canonical`
or evidence capture. It does not change the original producer digest.
The local commands above still use their original admission rules.

An opened, reopened or updated pull request selects its exact head commit
for the three hosted jobs. A missing head fails before checkout. The
summary distinguishes that commit from the event commit. Pushes and
pull requests never request guest boots.

The guest matrix and merged board require a separate manual request
with the selected branch's full commit SHA, the existing runner flag,
leases and approved inputs. A commit name is not an approval. Keep the
runner flag off unless the environment and workflow have been reviewed.
An unavailable requested board fails.
**Guest matrix: NOT RUN** means precisely that, even if every hosted
check passed. Checking a device node is not evidence of acceleration,
a guest boot or a supported kernel. The named TCG lane never replaces
any of the five KVM lanes.

## Lockfile for your machine

The repository's `toolchains.lock.json` records the release build.
Even a tool with the same version string can have different bytes.
With that lock, `MBPF102` (exit 3) names the mismatch. Keep the
reviewed lock and its sibling `pixi.lock` intact.

For a **local** build, first check that you trust the tools on
`PATH` and that the [versions](compatibility.md) are the ones you
intended. Run the following in your project directory with the
MojoBPF installation active. It runs the same version probes as
`doctor` (including `bpftool version`) and records the tool hashes,
any supported launcher's target hash, and the installed adapter
and its dependencies. The Python interpreter is informational.

```bash
python3 - <<'EOF'
import hashlib
import json
from importlib.resources import files
from mojobpf import ToolchainConfig, probe_toolchain

tools = {}
for tool in probe_toolchain(ToolchainConfig()).tools:
    if tool.name == "python":
        continue
    if tool.status != "present":
        raise SystemExit(f"{tool.name}: {tool.status}; check PATH and run mojobpf doctor")
    tools[tool.name] = {"version": tool.version, "sha256": tool.sha256,
                        "exec_sha256": tool.exec_sha256}

adapter = files("mojobpf") / "resources" / "adapter"
def digest(name):
    return hashlib.sha256((adapter / name).read_bytes()).hexdigest()

siblings = ("admission.json", "audit.py", "mojo_ir_adapter.py",
            "target_proof_table.json")
lock = {
    "schema_version": 1, "status": "bootstrap", "tools": tools,
    "generated_by": "install (local PATH and packaged adapter)",
    "license": "Apache-2.0 WITH LLVM-exception",
    "adapter": {"service_sha256": digest("adapter_service.py"),
                "siblings": {name: digest(name) for name in siblings}},
}
try:
    with open("toolchains.local.lock.json", "x", encoding="utf-8") as output:
        output.write(json.dumps(lock, indent=2, sort_keys=True) + "\n")
except FileExistsError:
    raise SystemExit("toolchains.local.lock.json exists; review it before re-pinning")
EOF
```

This recipe creates `toolchains.local.lock.json` once. Reuse it
for subsequent builds. It needs no sibling `pixi.lock` and does
not extend the release's support claim. Maintainers refreshing
the reviewed pins use the [inventory procedure](maintenance.md).

Select the new lock in the same shell and verify its tool pins:

```bash
lock=toolchains.local.lock.json
mojobpf doctor --strict --lockfile "$lock"
```

Return to the [counter build](#build-the-bundled-counter) or use
`--lockfile "$lock"` in your own project. Plain `doctor` is
informational: it can exit 0 with missing tools. The strict check
only gates tools and their pins. Use `mojobpf check --manifest mojobpf.toml
--lockfile "$lock"` to compile without keeping the outputs.

### Portable source build

The source archive includes a separate frozen Pixi environment for a
first counter build. Start in its extracted root and run
`sh quickstart/counter`. The wheel still supplies only the Python
driver, adapter and Mojo SDK; the frozen environment supplies the
compilers, Linux sysroot, development headers, linker and archiver.
The host needs a POSIX shell and [Pixi](https://pixi.sh/latest/installation/),
not Git, Python, a virtual environment, or a compiler. Target: x86-64
Linux with glibc (the solver targets glibc 2.28+, kernel 4.18+).
Those numbers describe the package resolution, not a qualification of
every kernel, CPU or distribution. Initial download needs network and
writable space for the Pixi cache, local environment and native build.
Budget 6 GiB free: the measured Fedora archive run used 2.5 GiB for
the cache and 2.5 GiB for the environment. The two lock resolutions
list about 592 MB of compressed packages apiece. For minimal images
without system CA certificates, use [Pixi 0.87.0](https://github.com/prefix-dev/pixi/releases/tag/v0.87.0)
or later; 0.83.0 can panic before downloading a package.

The default selects LLVM 22.1.8; `MOJOBPF_QUICKSTART_ENV=llvm7` selects
the separate 22.1.7 lock resolution. The selected CMake package, C++
headers, shared library loaded by the lowerer, llvm-config, opt and
BPF-enabled llc must agree. Set `LLVM_DIR` only if deliberately supplying
another coherent LLVM 22.1.x install. The release identity checks do not
change. A successful developer build and clean ELF inspection are not a
kernel verifier result or a release qualification.

The edit example changes the value increment from one to two, not a
stack offset. For the emitted one-slot counter instruction layout, the
loader-free path can distinguish a scalar increment (1–255) from
pointer arithmetic and requires all other instruction bytes to match
the reviewed counter. Other instruction layouts still face the normal
spill/shape checks; this is not support for arbitrary Mojo programs.

| What failed? | What to do |
|---|---|
| `pixi` missing | Install Pixi for Linux, reopen the shell if needed, and run `sh quickstart/counter`. |
| Unsupported platform | Use x86-64 Linux. The [Mojo SDK](https://mojolang.org/docs/requirements/) needs an x86-64-v3 CPU and glibc 2.34 or later. |
| Download failed | Restore access to the locked Modular and conda-forge channels. Rerun the same command; no system package changes are needed. |
| Unknown certificate issuer behind a proxy | Supply your organization's verified CA bundle with `SSL_CERT_FILE=/path/to/bundle.pem PIXI_TLS_ROOT_CERTS=system sh quickstart/counter`. Never disable TLS verification. |
| Wrong LLVM or missing BPF backend | `unset LLVM_DIR` and rerun `sh quickstart/counter` to select the frozen LLVM. Do not copy individual tools between installations. |
| No network after the first build | Run `PIXI_OFFLINE=true sh quickstart/counter` with the original project environment and cache intact. |
| Mojo source error | Fix the reported source location and rerun. Older good artifacts may still exist; require a successful exit before using them. |

If Linux kills `cc1plus` under memory pressure, you can finish the native
build with one job. In a fresh checkout of `v1.0.3` with the default Pixi
environment, run this from the source root after CMake has configured the
build. The wildcard should match exactly one build directory.

```sh
quickstart/.pixi/envs/default/bin/cmake --build quickstart/.pixi/lower/* \
    --target mojobpf-lower --parallel 1
sh quickstart/counter
```

**Compiler-only local lock.** A separate schema-1 local lock may set
`"purpose": "compile-only"` and leave `bpftool` out of its `tools` table.
With that lock, `check` and `build` admit the pinned Mojo frontend, LLVM
backend and adapter, produce the usual evidence, and never search for or
probe a loader. If the lock *does* name `bpftool`, its pin must match.
Omitting the purpose does not opt in. Locks with a VM record, native
candidate locks and `doctor --strict` retain their full requirements.
Do not edit a reviewed release lock to make a local build pass. Compiling
and inspecting a file does not establish that a kernel accepts it.

Without `--adapter`, `build` uses the packaged adapter, and the
SDK import path resolves through the installed package, so
installed builds need no repository-relative paths. The
packaging suites prove this from a clean virtual environment
(`tests/packaging/test_installed_build.py`).

## Layout and licenses

The wheel carries the tool modules, the eight Mojo SDK sources,
the three adapter scripts (byte-identical to the checkout's
`compiler/` sources) plus the admission descriptor and target
proof table, the twelve
contract schemas as installed data files
(`share/mojobpf/schemas/*.schema.json`), and the license texts;
its exact contents are pinned
(`tests/packaging/test_wheel_contents.py`). The first-party
license is `Apache-2.0 WITH LLVM-exception` (see `LICENSE` and
`THIRD_PARTY_NOTICES.md`, both shipped in the wheel).
Dependencies and user-authored BPF programs keep their own
licensing, and an ELF license declaration must accurately
reflect its program: it is never changed automatically to gain
kernel API access.

The adapter ships as Python source only: no adapter binary, no
compiled extensions, and no compiler binaries ride along
(`tests/packaging/test_wheel_contents.py::test_no_bundled_compiler`).
If a future release ever distributes an adapter binary, it will
carry a platform tag, declared dynamic dependencies, notices,
and a reproducible source build; that release is not this one.
