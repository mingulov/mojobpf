#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Prepare a disposable x86-64 Ubuntu 24.04 machine for the kernel
# suites: HOSTED_PREFIX=<dir outside the checkout> bash ci/hosted_provision.sh all
#
# Every download is checked against a hash in this repository each
# time it is used, so a restored cache is trusted no more than the
# network. QEMU is the exception: the signed Ubuntu archive vouches
# for it and the matrix report records its version. Any failure stops
# the run. There is no fallback to emulation.
set -euo pipefail

SCRIPT="$(readlink -f "${BASH_SOURCE[0]}")"
REPO="$(cd "$(dirname "$SCRIPT")/.." && pwd)"
LOCK="${HOSTED_LOCK:-$REPO/ci/kernels.lock.json}"
SOURCES="${HOSTED_KERNEL_SOURCES:-$REPO/ci/hosted_kernel_sources.json}"
CACHE_ROOT="${HOSTED_CACHE_ROOT:-$HOME/.cache/virtme-ng}"

# The test interpreter of the other lanes, from
# https://github.com/astral-sh/python-build-standalone/releases/tag/20261009
PYTHON_URL="https://github.com/astral-sh/python-build-standalone/releases/download/20261009/cpython-3.11.17+20261009-x86_64-unknown-linux-gnu-install_only.tar.gz"
PYTHON_SHA=035b0ccfe7f3d38ab3ddab505290d200c6a265b95fbd5fac76c358751d6bb6a8
# https://github.com/prefix-dev/pixi/releases/tag/v0.87.0
PIXI_URL=https://github.com/prefix-dev/pixi/releases/download/v0.87.0/pixi-x86_64-unknown-linux-musl.tar.gz
PIXI_SHA=8b101f60fcd7a3792e5788f92477f9e5d77ab7aa57f30ab25e244fbf7bac6aa7
# The static build published by the bpftool project, with libbpf 1.6:
# https://github.com/libbpf/bpftool/releases/tag/v7.6.0
BPFTOOL_URL=https://github.com/libbpf/bpftool/releases/download/v7.6.0/bpftool-v7.6.0-amd64.tar.gz
BPFTOOL_ARCHIVE_SHA=51ffd3dd4f46fdc46736433a971e828dc70835c6b18ad20cabffd10abcf00358
BPFTOOL_SHA=d3cf595a90a522367ba3f55a16f54d307f6d54df2219f5faad9b6e51b6a67a40
# Three suites pin the bytes of their C control objects, and those
# bytes name the compiler build. Only this Fedora clang reproduces them.
KOJI=https://kojipkgs.fedoraproject.org/packages
CLANG_RPMS="
81927347bc47e1a28df39948f06bb9420831fce3446a4b1b1f348783197f0697 llvm/22.1.8/4.fc44/data/signed/6d9f90a6/x86_64/clang-22.1.8-4.fc44.x86_64.rpm
fdd9a2a0098fb0b3fd1594020ff5fce44ce8e6c9cdc23d3a26eb0add086a073e llvm/22.1.8/4.fc44/data/signed/6d9f90a6/x86_64/clang-libs-22.1.8-4.fc44.x86_64.rpm
c033e24457336cc887611599a180b623893cefaf2ad0a540741fdd812b20a81d llvm/22.1.8/4.fc44/data/signed/6d9f90a6/x86_64/llvm-libs-22.1.8-4.fc44.x86_64.rpm
cde77df3beeca1283c16632fe0c1994418102dc9d21706dd7cc755cc95e83b8e libedit/3.1/59.20260512cvs.fc44/data/signed/6d9f90a6/x86_64/libedit-3.1-59.20260512cvs.fc44.x86_64.rpm
594ef5114f0713bdba2a819b70e662e67321755889247ffec2bed31ad6ca4d9f glibc/2.43/9.fc44/data/signed/6d9f90a6/x86_64/glibc-2.43-9.fc44.x86_64.rpm
"

fail() { printf 'hosted provision refused: %s\n' "$*" >&2; exit 2; }

require_env() {
    test "$(id -u)" -ne 0 || fail "refusing to provision as root"
    test "$(uname -m)" = x86_64 || fail "host is not x86_64"
    for tool in python3 curl sha256sum; do
        command -v "$tool" >/dev/null || fail "$tool is missing"
    done
    test -n "${HOSTED_PREFIX:-}" || fail "HOSTED_PREFIX is unset; name a directory outside the checkout"
    mkdir -p "$HOSTED_PREFIX/bin"
    check_prefix "$REPO" "$(readlink -f "$HOSTED_PREFIX")" || fail "bad HOSTED_PREFIX"
    DOWNLOADS="${HOSTED_DOWNLOADS:-$HOSTED_PREFIX/downloads}"
    mkdir -p "$DOWNLOADS"
}

# The installed-package suite refuses a toolchain found inside the checkout.
check_prefix() {
    if [[ -z "$2" || "$2" == "$1" || "$2" == "$1"/* ]]; then
        printf '%s\n' "prefix '$2' is not outside the checkout" >&2
        return 1
    fi
}

check_qemu_version() {
    if [[ ! "$1" =~ (^|[^0-9])8\.2\.[0-9]+([^0-9]|$) ]]; then
        printf '%s\n' "qemu is not Noble 8.2.x: $1" >&2
        return 1
    fi
}

check_vng_version() {
    if [[ "$1" != "$2" ]]; then
        printf '%s\n' "vng version '$1' does not match the lock '$2'" >&2
        return 1
    fi
}

# fetch URL SHA256: leave the verified file in $DOWNLOADS and name it
# in $fetched. A file already there is checked, never assumed good.
fetch() {
    local url=$1 sha=$2
    fetched="$DOWNLOADS/${url##*/}"
    if [[ ! -e "$fetched" ]]; then
        curl -fsSL --retry 3 --max-time 600 "$url" -o "$fetched.part" || fail "download failed: $url"
        mv -- "$fetched.part" "$fetched"
    fi
    printf '%s  %s\n' "$sha" "$fetched" | sha256sum --strict --quiet -c - >&2 \
        || fail "hash mismatch for $fetched; delete it (or the cache it came from) and rerun"
}

step_probe() {
    require_env
    test -c /dev/kvm || fail "/dev/kvm is absent; the kernel suites need KVM"
    # Hosted runners own /dev/kvm as root:kvm 0660 and the runner user is
    # not in that group. Runners live for one job, so open the device.
    if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
        sudo -n chmod 0666 /dev/kvm || fail "cannot open /dev/kvm to this user"
    fi
    python3 - <<'PY' || fail "KVM does not work here"
import fcntl
import os

fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC)
version = fcntl.ioctl(fd, 0xAE00)  # KVM_GET_API_VERSION
if version != 12:
    raise SystemExit("KVM API %d, expected 12" % version)
os.close(fcntl.ioctl(fd, 0xAE01, 0))  # KVM_CREATE_VM
print("kvm: API 12, VM creation works")
PY
}

step_qemu() {
    require_env
    sudo -n apt-get update -qq || fail "apt metadata refresh failed"
    # bsdtar unpacks the clang packages.
    sudo -n apt-get install -y -qq --no-install-recommends qemu-system-x86 libarchive-tools >/dev/null \
        || fail "package installation failed"
    installed="$(/usr/bin/qemu-system-x86_64 --version | head -n 1)"
    check_qemu_version "$installed" || fail "unexpected QEMU"
    echo "qemu: $installed"
}

step_vng() {
    require_env
    expected="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["runner"]["version"])' "$LOCK")"
    rm -rf "$HOSTED_PREFIX/vng"
    /usr/bin/python3 -m venv "$HOSTED_PREFIX/vng" || fail "cannot create the vng environment"
    # pip checks the hashes on cached wheels too.
    "$HOSTED_PREFIX/vng/bin/pip" install -q --disable-pip-version-check --cache-dir "$DOWNLOADS/pip" \
        --only-binary=:all: --require-hashes -r "$REPO/ci/vng-requirements.txt" || fail "cannot install $expected"
    observed="$("$HOSTED_PREFIX/vng/bin/vng" --version)" || fail "vng --version failed"
    check_vng_version "$observed" "$expected" || fail "unexpected vng"
    ln -sfn "$HOSTED_PREFIX/vng/bin/vng" "$HOSTED_PREFIX/bin/vng"
    ln -sfn "$HOSTED_PREFIX/vng/bin/virtme-run" "$HOSTED_PREFIX/bin/virtme-run"
    echo "vng: $observed"
}

step_python() {
    require_env
    fetch "$PYTHON_URL" "$PYTHON_SHA"
    rm -rf "$HOSTED_PREFIX/python"
    tar -xzf "$fetched" -C "$HOSTED_PREFIX"
    "$HOSTED_PREFIX/python/bin/python3" -m pip install -q --disable-pip-version-check --cache-dir "$DOWNLOADS/pip" \
        --only-binary=:all: --require-hashes -r "$REPO/ci/canonical-test-requirements.txt" \
        || fail "cannot install the test requirements"
    "$HOSTED_PREFIX/python/bin/python3" --version
}

# All lanes, or only the lane ids given as arguments.
step_kernels() {
    require_env
    plan="$(python3 - "$LOCK" "$SOURCES" "$@" <<'PY'
import json
import sys

lock = json.load(open(sys.argv[1]))
sources = json.load(open(sys.argv[2]))
wanted = set(sys.argv[3:])
unknown = wanted - {lane["id"] for lane in lock["lanes"]}
if unknown:
    raise SystemExit("unknown lane(s): %s" % ", ".join(sorted(unknown)))
rows = {}
for lane in lock["lanes"]:
    if wanted and lane["id"] not in wanted:
        continue
    for deb in lane["kernel_debs"]:
        if deb["file"] not in sources:
            raise SystemExit("no reviewed URL for %s" % deb["file"])
        rows[lane["release"], sources[deb["file"]], deb["sha256"]] = None
for row in rows:
    print("|".join(row))
PY
    )" || fail "kernel fetch plan failed"
    test -n "$plan" || fail "the lock names no kernels"
    while IFS='|' read -r release url sha; do
        fetch "$url" "$sha"
        # The layout vng itself writes, so it never downloads anything.
        dest="$CACHE_ROOT/$release/amd64"
        mkdir -p "$dest"
        cp -- "$fetched" "$dest/"
        dpkg -x "$fetched" "$dest" || fail "cannot unpack $fetched"
        echo "kernel: $release ${fetched##*/}"
    done <<<"$plan"
}

step_tools() {
    require_env
    fetch "$BPFTOOL_URL" "$BPFTOOL_ARCHIVE_SHA"
    tar -xzf "$fetched" -C "$HOSTED_PREFIX" bpftool
    printf '%s  %s\n' "$BPFTOOL_SHA" "$HOSTED_PREFIX/bpftool" | sha256sum --strict --quiet -c - || fail "unexpected bpftool"
    # Ubuntu has its own bpftool wrapper in /usr/sbin. The host PATH
    # starts with /usr/local, but the guests, which share this root file
    # system, look in /bin first and in /usr/local last.
    sudo -n install -m 0755 "$HOSTED_PREFIX/bpftool" /usr/local/bin/bpftool
    sudo -n install -m 0755 "$HOSTED_PREFIX/bpftool" /usr/bin/bpftool
    cat >"$HOSTED_PREFIX/bpftool-pins.json" <<JSON
{"schema_version": 1, "status": "reviewed", "generated_by": "ci/hosted_provision.sh",
 "bpftool": {"version": "bpftool v7.6.0", "sha256": "$BPFTOOL_SHA", "exec_sha256": null}}
JSON

    fedora="$HOSTED_PREFIX/fedora"
    rm -rf "$fedora"
    mkdir "$fedora"
    while read -r sha rpm; do
        test -n "$rpm" || continue
        fetch "$KOJI/$rpm" "$sha"
        bsdtar -xf "$fetched" -C "$fedora" './usr/*' || fail "cannot unpack $fetched"
    done <<<"$CLANG_RPMS"
    # Fedora's loader and C library, with the host's other libraries.
    cat >"$HOSTED_PREFIX/bin/clang" <<SH
#!/bin/sh
exec "$fedora/usr/lib64/ld-linux-x86-64.so.2" --argv0 clang \\
    --library-path "$fedora/usr/lib64:$fedora/usr/lib64/llvm22/lib64:/usr/lib/x86_64-linux-gnu" \\
    "$fedora/usr/bin/clang-22" -resource-dir "$fedora/usr/lib/clang/22" "\$@"
SH
    chmod 0755 "$HOSTED_PREFIX/bin/clang"
    "$HOSTED_PREFIX/bin/clang" --version | head -n 1 | grep -Fx "clang version 22.1.8 (Fedora 22.1.8-4.fc44)" \
        || fail "unexpected clang"
    # clang --target=bpf does not search the multiarch directory that
    # holds <asm/types.h> on Ubuntu.
    test -e /usr/include/asm || sudo -n ln -s x86_64-linux-gnu/asm /usr/include/asm
}

step_toolchain() {
    require_env
    fetch "$PIXI_URL" "$PIXI_SHA"
    tar -xzf "$fetched" -C "$HOSTED_PREFIX" pixi
    mkdir -p "$HOSTED_PREFIX/toolchain"
    cp "$REPO/quickstart/pixi.toml" "$REPO/quickstart/pixi.lock" "$HOSTED_PREFIX/toolchain/"
    "$HOSTED_PREFIX/pixi" install --frozen --manifest-path "$HOSTED_PREFIX/toolchain/pixi.toml" \
        || fail "toolchain installation failed"
    env="$HOSTED_PREFIX/toolchain/.pixi/envs/default"
    # Only these go on PATH: the environment also has a Python. Mojo
    # warns when it cannot find its crash handler, and the suites
    # refuse compiler warnings.
    for tool in mojo modular-crashpad-handler llc opt llvm-config; do
        test -x "$env/bin/$tool" || fail "$tool is missing from the toolchain"
        ln -sfn "$env/bin/$tool" "$HOSTED_PREFIX/bin/$tool"
    done
    cross="$env/bin/x86_64-conda-linux-gnu"
    "$env/bin/cmake" -S "$REPO/compiler" -B "$HOSTED_PREFIX/lower" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
        -DCMAKE_PREFIX_PATH="$env" -DLLVM_DIR="$("$env/bin/llvm-config" --cmakedir)" \
        -DCMAKE_MAKE_PROGRAM="$env/bin/ninja" -DCMAKE_C_COMPILER="$cross-gcc" -DCMAKE_CXX_COMPILER="$cross-g++" \
        -DCMAKE_AR="$cross-ar" -DCMAKE_RANLIB="$cross-ranlib" -DCMAKE_LINKER="$cross-ld" >/dev/null \
        || fail "cannot configure the lowerer"
    "$env/bin/cmake" --build "$HOSTED_PREFIX/lower" --target mojobpf-lower || fail "cannot build the lowerer"
    # The installed package looks the lowerer up on PATH.
    ln -sfn "$HOSTED_PREFIX/lower/mojobpf-lower" "$HOSTED_PREFIX/bin/mojobpf-lower"
    # These builds differ from the release lock's, so record their
    # hashes in a local lock, as docs/install.md describes. The matrix
    # report repeats it.
    PATH="$HOSTED_PREFIX/bin:/usr/local/bin:$PATH" PYTHONPATH="$REPO/src" MODULAR_HOME="$env/share/max" \
        python3 - "$REPO/toolchains.lock.json" "$HOSTED_PREFIX/toolchains.local.lock.json" <<'PY' || fail "cannot lock the local tools"
import hashlib
import json
import shutil
import subprocess
import sys

from mojobpf import ToolchainConfig, probe_toolchain

release = json.load(open(sys.argv[1]))
tools = {}
for tool in probe_toolchain(ToolchainConfig()).tools:
    if tool.name not in ("mojo", "llc", "bpftool"):
        continue
    if tool.status != "present":
        raise SystemExit("%s: %s" % (tool.name, tool.status))
    tools[tool.name] = {"version": tool.version, "sha256": tool.sha256, "exec_sha256": tool.exec_sha256}
if len(tools) != 3:
    raise SystemExit("found only %s" % sorted(tools))
# Only recorded, never admitted. llc hides its version from the probe
# above; llvm-config comes from the same package.
for name in ("clang", "llvm-config"):
    path = shutil.which(name)
    output = subprocess.run([path, "--version"], check=True, capture_output=True, text=True).stdout
    tools[name] = {"version": output.splitlines()[0], "exec_sha256": None,
                   "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest()}
for name, tool in sorted(tools.items()):
    print("toolchain: %s %s" % (name, tool["version"]))
with open(sys.argv[2], "w") as out:
    json.dump({"schema_version": 1, "status": "bootstrap", "generated_by": "ci/hosted_provision.sh",
               "license": release["license"], "adapter": release["adapter"], "tools": tools}, out, indent=2)
PY
}

# Boot one guest and prove it is the locked kernel under KVM, with the
# pinned bpftool: vng falls back to emulation without failing.
step_boot() {
    require_env
    read -r release kernel accelerator < <(python3 - "$LOCK" "${1:?lane id}" <<'PY'
import json
import sys

for lane in json.load(open(sys.argv[1]))["lanes"]:
    if lane["id"] == sys.argv[2]:
        print(lane["release"], lane["kernel_release"], lane["accelerator"])
PY
    ) || fail "unknown lane $1"
    test "$accelerator" = kvm || fail "lane $1 does not use KVM"
    # shellcheck disable=SC2016 # the guest expands these
    guest="$(PATH="$HOSTED_PREFIX/bin:$PATH" timeout 120 vng --run "$release" --exec \
        'echo; echo "guest $(uname -r) $(cat /sys/devices/system/clocksource/clocksource0/available_clocksource)"
         echo; echo "bpftool $(sha256sum "$(command -v bpftool)")"' \
        </dev/null)" || fail "the guest did not boot: $guest"
    grep -F "guest $kernel " <<<"$guest" | grep -F kvm-clock || fail "not kernel $kernel under KVM: $guest"
    grep -F "bpftool $BPFTOOL_SHA " <<<"$guest" || fail "the guest finds another bpftool: $guest"
}

# What the matrix runner needs besides $HOSTED_PREFIX/bin on PATH.
step_env() {
    require_env
    cat <<ENV
MODULAR_HOME=$HOSTED_PREFIX/toolchain/.pixi/envs/default/share/max
MOJOBPF_LOWER=$HOSTED_PREFIX/lower/mojobpf-lower
MOJOBPF_BPFTOOL_PINS=$HOSTED_PREFIX/bpftool-pins.json
ENV
}

usage() {
    cat <<'EOF'
usage: HOSTED_PREFIX=<dir> hosted_provision.sh STEP
steps: probe qemu vng python kernels [LANE...] tools toolchain all [LANE...]
       boot LANE, env
Prepare a disposable Ubuntu 24.04 machine for ci/run_vm_tests.py.
env prints the variables the runner needs besides <dir>/bin on PATH,
one NAME=VALUE per line.
EOF
}

main() {
    local step="${1:-}"
    test $# -eq 0 || shift
    case "$step" in
        --help|-h) usage ;;
        probe|qemu|vng|python|tools|toolchain|env) "step_$step" ;;
        kernels|boot) "step_$step" "$@" ;;
        all) step_probe; step_qemu; step_vng; step_python; step_kernels "$@"; step_tools; step_toolchain ;;
        *) usage >&2; return 2 ;;
    esac
}

if [[ "${HOSTED_PROVISION_SOURCED:-}" != "1" ]]; then
    main "$@"
fi
