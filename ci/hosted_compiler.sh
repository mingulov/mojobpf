#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Use from the checkout root on a fresh x86_64 ubuntu-22.04 runner:
#   bash ci/hosted_compiler.sh provision
#   bash ci/hosted_compiler.sh install
#   bash ci/hosted_compiler.sh run COMMAND [ARG ...]
# Downloads land in $RUNNER_TEMP/mojobpf-downloads, which a cache may restore.
# Each file is checked on every use, so a cache is trusted no more than the
# network. RPM scriptlets are never run. No host files, loader cache or RPM DB are changed.
set -euo pipefail

: "${RUNNER_TEMP:?need a private runner temporary directory}"
test "$(uname -m)" = x86_64
test "$(id -u)" != 0
stage="$RUNNER_TEMP/mojobpf-compiler"
cache="$RUNNER_TEMP/mojobpf-downloads"
prefix="$stage/tools/usr"
llvm="$prefix/lib64/llvm22"
root=/work/mojobpf
mojo="$root/.pixi/envs/default"

# fetch URL SHA256: leave the verified file in $cache under the URL's last part.
fetch() {
    local file="$cache/${1##*/}"
    if [[ ! -e "$file" ]]; then
        curl -fsSL --proto '=https' --retry 3 --max-time 240 "$1" -o "$file.part"
        mv -- "$file.part" "$file"
    fi
    printf '%s  %s\n' "$2" "$file" | sha256sum --check -
}

# Fedora 44 release and updates repositories. Never substitute a newer build.
fetch_rpm() {
    local rpm=$1 sha=$2 base=https://dl.fedoraproject.org/pub/fedora/linux
    case "$rpm" in
        bpftool-*|fedora-gpg-keys-*) base+=/releases/44/Everything/x86_64/os/Packages ;;
        *) base+=/updates/44/Everything/x86_64/Packages ;;
    esac
    local url="$base/${rpm:0:1}/$rpm"
    # This build has rotated out of updates. Use its signed Koji copy,
    # not the unsigned build output or a newer glibc.
    if [[ "$rpm" == glibc-2.43-9.fc44.x86_64.rpm ]]; then
        url="https://kojipkgs.fedoraproject.org/packages/glibc/2.43/9.fc44/data/signed/6d9f90a6/x86_64/$rpm"
    fi
    fetch "$url" "$sha"
}

# unpack RPM PATTERN: extract into the current directory, as this user.
unpack() {
    rpm2cpio "$cache/$1" | cpio --quiet -idm --no-absolute-filenames "$2"
}

# Each package is also checked with an empty private RPM DB containing
# only the Fedora 44 primary key 36F6 12DC F27F 7D1A 48A8 35E4 DBFC F71C 6D9F 90A6.
signature() {
    local result
    result=$(LC_ALL=C rpmkeys --dbpath "$stage/db" --checksig --verbose "$cache/$1")
    [[ "$result" == *"key ID 6d9f90a6: OK"* && "$result" == *"Payload SHA256 digest: OK"* ]] \
        || { printf '%s\n' "$result" >&2; return 1; }
}

# Bind the Fedora runtime only in the private namespace, not onto the host.
# The build driver intentionally scrubs LD_LIBRARY_PATH. Fedora's loader and
# the approved libm/libc/libdl must actually be used, not just discoverable.
# Ubuntu's linker scripts use absolute multiarch paths. Fedora libedit
# requires GLIBC_2.42 and LLVM needs libm's fmod/fmodf at GLIBC_2.38.
# Use the same signed runtime at link time and at execution.
ns=(bwrap --die-with-parent --unshare-user --unshare-pid
    --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind-try /opt /opt
    --symlink usr/bin /bin --symlink usr/sbin /sbin
    --symlink usr/lib /lib --symlink usr/lib64 /lib64
    --ro-bind "$stage/runtime/usr/lib64" /usr/lib64
    --ro-bind "$stage/runtime/usr/lib64/libc.so.6" /usr/lib/x86_64-linux-gnu/libc.so.6
    --ro-bind "$stage/runtime/usr/lib64/libm.so.6" /usr/lib/x86_64-linux-gnu/libm.so.6
    --tmpfs /tmp --dev /dev --proc /proc)

case "${1:-}" in
    provision)
        mkdir -p "$cache"
        mkdir "$stage" "$stage/db" "$stage/tools" "$stage/runtime" "$stage/c-fixtures" "$stage/uapi"
        keys=fedora-gpg-keys-44-1.noarch.rpm
        fetch_rpm "$keys" 586631445cb43412af8125af71c44d3eca2851f074154a81093faec6514dac5f
        rpm2cpio "$cache/$keys" | cpio --quiet -i --to-stdout \
            ./etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-44-primary > "$stage/key.asc"
        printf '%s  %s\n' 93642aec521a1e5e96dd715f7ae0ec0850ebc9de09a94ce03cae5263f26cc18a "$stage/key.asc" \
            | sha256sum --check -
        rpmkeys --dbpath "$stage/db" --import "$stage/key.asc"
        signature "$keys"
        # LLVM's CMake package checks imported archive/test targets even with
        # BUILD_TESTING=OFF. bpftool 7.6.0 independently links LLVM 21.
        while read -r sha rpm; do
            fetch_rpm "$rpm" "$sha"
            signature "$rpm"
            case "$rpm" in
                gcc15-*) dest="$stage/c-fixtures" ;;
                glibc-*|libbpf-*|libedit-*) dest="$stage/runtime" ;;
                *) dest="$stage/tools" ;;
            esac
            (cd "$dest" && unpack "$rpm" './usr/*')
        done <<'RPMS'
cd6c958ff06a3b6c687f7cf28c597891617b7ba40d42cac0e321663be322b360 gcc15-15.3.1-1.fc44.x86_64.rpm
594ef5114f0713bdba2a819b70e662e67321755889247ffec2bed31ad6ca4d9f glibc-2.43-9.fc44.x86_64.rpm
0e42e2ea709c35f401dc367e485cbac57c8216acb28d52416d9ba98e8f913408 bpftool-7.6.0-3.fc44.x86_64.rpm
fa02ef95e23708061adb6b59fc69741a27c119c8f43dafa477c5b55600fbd9b9 libbpf-1.6.3-2.fc44.x86_64.rpm
cde77df3beeca1283c16632fe0c1994418102dc9d21706dd7cc755cc95e83b8e libedit-3.1-59.20260512cvs.fc44.x86_64.rpm
812227535872ae3d9268a39731f88b8956ec4e11d2715c9c556a99d36dd1816a llvm21-libs-21.1.8-5.fc44.x86_64.rpm
81927347bc47e1a28df39948f06bb9420831fce3446a4b1b1f348783197f0697 clang-22.1.8-4.fc44.x86_64.rpm
fdd9a2a0098fb0b3fd1594020ff5fce44ce8e6c9cdc23d3a26eb0add086a073e clang-libs-22.1.8-4.fc44.x86_64.rpm
70699af848efea9e9a766fae58afae7f6bd46b1db0adf38c68c1a2d39e143a8a llvm-22.1.8-4.fc44.x86_64.rpm
c22b616026fab232529c678624760bca93ad429329c3cee4d1495b6db632f0e3 llvm-devel-22.1.8-4.fc44.x86_64.rpm
f6375b22d6d14c89f18549b5e20ca3502ca87945002b20af50ec51f4255215f7 llvm-googletest-22.1.8-4.fc44.x86_64.rpm
c033e24457336cc887611599a180b623893cefaf2ad0a540741fdd812b20a81d llvm-libs-22.1.8-4.fc44.x86_64.rpm
183383d5f2d6110e6bf05ec9afe7ad511769f6a2631f5ff5cef1636ba2f337c1 llvm-static-22.1.8-4.fc44.x86_64.rpm
92e6eae64fcdcba4478264bcae7e1f70a96ab74d721be73451785e0ed1d22f2e llvm-test-22.1.8-4.fc44.x86_64.rpm
RPMS
        # Two UAPI texts of Linux 6.12.118.
        # The runner's linux-libc-dev predates some BTF kinds and program flags.
        while read -r sha name; do
            fetch "https://raw.githubusercontent.com/gregkh/linux/v6.12.118/include/uapi/linux/$name" "$sha"
            cp -- "$cache/$name" "$stage/uapi/$name"
        done <<'UAPI'
6553169c1013e3b9caf7b87372e37fe7a301dc3155b188d4d6ae85bfb0f5bab3 bpf.h
62e3da6eaf7abbc289e3451bbca664872addb0722e538fa69a313b389efccc9d btf.h
UAPI
        # The independent C controls require _BitInt and __typeof_unqual.
        # Keep the distribution's multiarch headers and C startup files.
        cat > "$stage/c-fixtures/usr/bin/gcc" <<'GCC'
#!/bin/sh
exec "$(dirname "$0")/gcc-15" -B/usr/lib/x86_64-linux-gnu/ -isystem /usr/include/x86_64-linux-gnu "$@"
GCC
        chmod 755 "$stage/c-fixtures/usr/bin/gcc"
        # Fedora's alternatives entry is normally created by its package manager.
        ln -s ../lib64/llvm22/bin/llvm-config "$prefix/bin/llvm-config"
        printf '%s\n' /usr/lib64 "$prefix/lib64" "$prefix/lib64/llvm21/lib64" \
            /usr/lib/x86_64-linux-gnu > "$stage/ld.so.conf"
        "${ns[@]}" --bind "$stage" "$stage" --chdir / -- \
            /usr/sbin/ldconfig -i -X -f "$stage/ld.so.conf" -C "$stage/ld.so.cache"
        ;;
    install)
        # Pixi renders 18 absolute prefixes in modular.cfg. Install directly
        # at the exact hosted prefix so no file needs rewriting. The online
        # step only sees a read-only checkout plus its empty output directory.
        test -f "$stage/ld.so.cache"
        fetch https://github.com/prefix-dev/pixi/releases/download/v0.83.0/pixi-x86_64-unknown-linux-musl.tar.gz \
            064f371e692aaa3400ac581c89da2843c91437f20c2d9155395a5d0037f33551
        tar -xzf "$cache/pixi-x86_64-unknown-linux-musl.tar.gz" -C "$stage" pixi
        mkdir "$PWD/.pixi"
        bwrap --die-with-parent --unshare-user --unshare-pid \
            --ro-bind /usr /usr --ro-bind /etc /etc \
            --ro-bind-try /run/systemd/resolve /run/systemd/resolve \
            --symlink usr/bin /bin --symlink usr/sbin /sbin \
            --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
            --tmpfs /tmp --dev /dev --proc /proc --dir /tmp/home \
            --ro-bind "$stage/pixi" /tools/pixi --ro-bind "$PWD" "$root" \
            --bind "$PWD/.pixi" "$root/.pixi" --chdir "$root" \
            --clearenv --setenv HOME /tmp/home --setenv LANG C.UTF-8 \
            --setenv PATH /usr/bin:/bin --setenv PIXI_NO_PROGRESS true \
            -- /tools/pixi install --frozen
        test -x .pixi/envs/default/bin/mojo
        printf '%s  %s\n' 96910ab8d6fa456c6b3d80c046814eb05d711cd9b0255f9c04b344aa49030183 \
            .pixi/envs/default/share/max/modular.cfg | sha256sum --check -
        # Check synthetic file handoff in a fresh sandbox configured like
        # the test workers, before a long compiler run.
        bash "$0" run .venv/python/bin/python3 -I -B - <<'PY'
import os
import subprocess
import sys
import tempfile
import traceback

sys.path.insert(0, "src")
from mojobpf import sealed_fs

if subprocess.check_output(["gcc", "-dumpfullversion"], text=True).strip() != "15.3.1":
    raise SystemExit("unexpected C fixture compiler")
with tempfile.TemporaryDirectory() as work:
    fd = os.open(work, os.O_DIRECTORY | os.O_RDONLY)
    try:
        sealed_fs.install_sealed(fd, "fixture", b"fixture", 0o444)
    except (OSError, AssertionError) as err:
        cause = err.__cause__ or err
        phase = "install_sealed"
        for frame, _ in traceback.walk_tb(cause.__traceback__):
            name = frame.f_code.co_name
            if name in {"_held_read_lease", "_link_tmpfile", "confirm_own_link",
                        "_verify_install", "confirm_quiet", "check_publication"}:
                phase = name
        number = cause.errno if isinstance(cause, OSError) else None
        raise SystemExit(f"staging fixture failed at {phase}, errno={number}") from None
    finally:
        os.close(fd)
print("compiler fixtures: GCC 15.3.1 and sealed staging verified")
PY
        ;;
    run)
        shift
        test "$#" -gt 0
        test -f "$stage/ld.so.cache"
        # The release verifier also checks recorded absolute names if
        # installed. Keep any host equivalents consistent with PATH inside
        # the namespace; an unversioned distro llc may itself be a symlink.
        for tool in llc bpftool; do
            if [[ -f "/usr/bin/$tool" ]]; then
                target=$(realpath -e "/usr/bin/$tool")
                ns+=(--ro-bind "$prefix/bin/$tool" "$target")
            fi
        done
        # Do not change the native CMake build or the Mojo installation.
        path="$prefix/bin:$llvm/bin:$root/.venv/python/bin:$mojo/bin:/usr/bin:/usr/local/bin:/bin"
        if [[ "$1" == .venv/python/bin/python3 ]]; then
            path="$stage/c-fixtures/usr/bin:$path"
            ns+=(--ro-bind "$stage/uapi/bpf.h" /usr/include/linux/bpf.h
                 --ro-bind "$stage/uapi/btf.h" /usr/include/linux/btf.h)
        fi
        exec "${ns[@]}" --unshare-net --ro-bind "$stage" "$stage" \
            --ro-bind "$stage/ld.so.cache" /etc/ld.so.cache \
            --bind "$PWD" "$root" --chdir "$root" --dir /tmp/home \
            --clearenv --setenv HOME /tmp/home --setenv LANG C.UTF-8 \
            --setenv PATH "$path" \
            --setenv MODULAR_HOME "$mojo/share/max" \
            --setenv MOJOBPF_LOWER "$root/build/lower/mojobpf-lower" \
            --setenv MOJOBPF_LLVM_CONFIG "$llvm/bin/llvm-config" \
            --setenv LLVM_DIR "$llvm/lib64/cmake/llvm" -- "$@"
        ;;
    *) echo "usage: $0 provision | install | run COMMAND [ARG ...]" >&2; exit 2 ;;
esac
