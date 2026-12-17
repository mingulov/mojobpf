# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Isolated GitHub-hosted qualification provisioner. Every step fails
# closed: KVM is probed (never assumed), QEMU comes from the
# authenticated Noble archive, vng matches the lock's exact version
# string, kernel debs verify against ci/kernels.lock.json hashes, and
# the consumer toolchain reuses the reviewed pixi lock at an
# independent path. The profile step binds every observed input into
# profile_sha256 for independent owner approval before real
# qualification. Usage: HOSTED_PREFIX=$HOME/hosted-qual bash ci/hosted_provision.sh all
set -euo pipefail

SCRIPT="$(readlink -f "${BASH_SOURCE[0]}")"
REPO="$(cd "$(dirname "$SCRIPT")/.." && pwd)"
LOCK="${HOSTED_LOCK:-$REPO/ci/kernels.lock.json}"
SOURCES="${HOSTED_KERNEL_SOURCES:-$REPO/ci/hosted_kernel_sources.json}"
CACHE_ROOT="${HOSTED_CACHE_ROOT:-$HOME/.cache/virtme-ng}"
REQUIRED_DISK_GB="${HOSTED_REQUIRED_DISK_GB:-10}"

fail() { printf '%s\n' "hosted provision refused: $1" >&2; exit 2; }

require_prefix() {
    test -n "${HOSTED_PREFIX:-}" || fail "HOSTED_PREFIX is unset"
    mkdir -p "$HOSTED_PREFIX" || fail "cannot create $HOSTED_PREFIX"
}

require_env() {
    test "$(id -u)" -ne 0 || fail "refusing to provision as root"
    test "$(uname -m)" = x86_64 || fail "host is not x86_64"
    command -v python3 >/dev/null || fail "python3 is missing"
    command -v curl >/dev/null || fail "curl is missing"
    command -v sha256sum >/dev/null || fail "sha256sum is missing"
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

check_consumer_prefix() {
    if [[ -z "$2" || "$2" == "$1" || "$2" == "$1"/* ]]; then
        printf '%s\n' "consumer prefix '$2' is not outside the checkout" >&2
        return 1
    fi
}

step_probe() {
    require_env
    require_prefix
    command -v cc >/dev/null || fail "a host C compiler is missing for the KVM probe"
    test -c /dev/kvm || fail "/dev/kvm is absent or not a character device"
    stat -c 'kvm.device=%F mode=%a owner=%U group=%G' /dev/kvm >"$HOSTED_PREFIX/kvm.env"
    work="$(mktemp -d "$HOSTED_PREFIX/kvm-probe.XXXXXX")"
    trap 'rm -rf "$work"' RETURN
    cat >"$work/api.c" <<'EOF'
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>
int main(void) {
    if (geteuid() == 0) return 1;
    int fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open /dev/kvm"); return 2; }
    int version = ioctl(fd, KVM_GET_API_VERSION, 0);
    if (version != 12) { fprintf(stderr, "KVM API %d, expected 12\n", version); return 3; }
    int vm = ioctl(fd, KVM_CREATE_VM, 0);
    if (vm < 0) { perror("KVM_CREATE_VM"); return 4; }
    printf("kvm.api=%d vm_create=ok\n", version);
    close(vm);
    close(fd);
    return 0;
}
EOF
    cc -Wall -Wextra -Werror -O2 "$work/api.c" -o "$work/api" >&2 || fail "cannot build the KVM probe"
    if [[ -r /dev/kvm && -w /dev/kvm ]]; then
        printf '#!/bin/bash\nexec "$@"\n' >"$HOSTED_PREFIX/as-kvm"
        "$work/api" >>"$HOSTED_PREFIX/kvm.env" || fail "KVM API probe failed"
        echo "kvm.access=direct" >>"$HOSTED_PREFIX/kvm.env"
    else
        test "$(stat -c %G /dev/kvm)" = kvm || fail "/dev/kvm group is not kvm"
        runner_uid="$(id -u)"
        kvm_gid="$(stat -c %g /dev/kvm)"
        test "$runner_uid" -gt 0 && test "$kvm_gid" -gt 0 || fail "bad probe ids"
        command -v sudo >/dev/null || fail "sudo is missing for the kvm group drop"
        command -v setpriv >/dev/null || fail "setpriv is missing for the kvm group drop"
        cat >"$HOSTED_PREFIX/as-kvm" <<EOF
#!/bin/bash
exec /usr/bin/sudo -n /usr/bin/setpriv --reuid=$runner_uid --regid=$kvm_gid --clear-groups --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs -- "\$@"
EOF
        "$HOSTED_PREFIX/as-kvm" "$work/api" >>"$HOSTED_PREFIX/kvm.env" || fail "KVM API probe failed"
        echo "kvm.access=setpriv-kvm-gid" >>"$HOSTED_PREFIX/kvm.env"
    fi
    chmod 755 "$HOSTED_PREFIX/as-kvm"
    avail_kb="$(df --output=avail -k "$HOSTED_PREFIX" | tail -n 1 | tr -d ' ')"
    echo "disk.avail_kb=$avail_kb" >>"$HOSTED_PREFIX/kvm.env"
    test "$avail_kb" -ge $((REQUIRED_DISK_GB * 1024 * 1024)) || fail "less than ${REQUIRED_DISK_GB}GB free under $HOSTED_PREFIX"
}

step_qemu() {
    require_env
    require_prefix
    command -v sudo >/dev/null || fail "sudo is missing for package installation"
    sudo -n true || fail "passwordless sudo is unavailable"
    test -s /usr/share/keyrings/ubuntu-archive-keyring.gpg || fail "Ubuntu archive keyring is absent (not a Noble runner?)"
    apt_root="$(mktemp -d /tmp/mojobpf-apt.XXXXXX)"
    mkdir "$apt_root/lists"
    chmod 755 "$apt_root" "$apt_root/lists"
    cat >"$apt_root/noble.sources" <<'APT'
Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
APT
    chmod 644 "$apt_root/noble.sources"
    apt_options=(
        "-o" "Dir::Etc::sourcelist=$apt_root/noble.sources"
        "-o" "Dir::Etc::sourceparts=-"
        "-o" "Dir::State::lists=$apt_root/lists"
        "-o" "APT::Update::Error-Mode=any"
        "-o" "APT::Get::AllowUnauthenticated=false"
        "-o" "Acquire::AllowInsecureRepositories=false"
        "-o" "Acquire::AllowDowngradeToInsecureRepositories=false"
        "-o" "Acquire::https::Verify-Peer=true"
        "-o" "Acquire::https::Verify-Host=true"
        "-o" "Acquire::Languages=none"
    )
    sudo -n apt-get "${apt_options[@]}" update -qq || fail "authenticated Noble metadata refresh failed"
    : >"$HOSTED_PREFIX/qemu.env"
    for name in qemu-system-x86 bwrap; do
        version="$(apt-cache "${apt_options[@]}" policy "$name" | awk '/^[[:space:]]*Candidate:/ {print $2}')"
        [[ "$version" =~ ^[0-9][A-Za-z0-9.+:~-]+$ ]] || fail "no pinned candidate for $name"
        expected="$(apt-cache "${apt_options[@]}" show "$name=$version" | awk '/^SHA256:/ {print $2}' | sort -u)"
        [[ "$expected" =~ ^[a-f0-9]{64}$ ]] || fail "no unique index hash for $name=$version"
        (cd "$apt_root" && apt-get "${apt_options[@]}" download "$name=$version") || fail "download failed for $name=$version"
        matches=("$apt_root/${name}"_*.deb)
        test "${#matches[@]}" -eq 1 || fail "ambiguous download for $name"
        printf '%s  %s\n' "$expected" "${matches[0]}" | sha256sum --strict -c - || fail "hash mismatch for $name=$version"
        test "$(dpkg-deb -f "${matches[0]}" Package)" = "$name" || fail "downloaded Package is not $name"
        test "$(dpkg-deb -f "${matches[0]}" Version)" = "$version" || fail "downloaded Version is not $version"
        printf 'qemu.%s.version=%s\nqemu.%s.sha256=%s\n' "$name" "$version" "$name" "$expected" >>"$HOSTED_PREFIX/qemu.env"
        debs+=("${matches[0]}")
    done
    sudo -n apt-get "${apt_options[@]}" install -y --no-install-recommends "${debs[@]}" || fail "package installation failed"
    installed="$(/usr/bin/qemu-system-x86_64 --version | head -n 1)"
    check_qemu_version "$installed" || fail "installed QEMU is outside Noble 8.2.x"
    printf 'qemu.installed=%s\n' "$installed" >>"$HOSTED_PREFIX/qemu.env"
    printf 'bwrap.installed=%s\n' "$(bwrap --version)" >>"$HOSTED_PREFIX/qemu.env"
}

step_vng() {
    require_env
    require_prefix
    expected="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["runner"]["version"])' "$LOCK")"
    test -n "$expected" || fail "no runner version in $LOCK"
    python3 -m venv --help >/dev/null 2>&1 || fail "python3 venv support is missing"
    rm -rf "$HOSTED_PREFIX/vng"
    python3 -m venv "$HOSTED_PREFIX/vng" || fail "cannot create the vng venv"
    venv_python="$HOSTED_PREFIX/vng/bin/python"
    "$HOSTED_PREFIX/vng/bin/pip" install "virtme-ng==${expected#virtme-ng }" || fail "cannot install virtme-ng $expected"
    observed="$("$venv_python" -m vng --version)" || fail "vng --version failed"
    check_vng_version "$observed" "$expected" || fail "installed vng is not $expected"
    {
        echo "vng.expected=$expected"
        echo "vng.observed=$observed"
        echo "vng.freeze=$("$HOSTED_PREFIX/vng/bin/pip" freeze 2>/dev/null | grep -i '^virtme-ng==' || true)"
    } >"$HOSTED_PREFIX/vng.env"
}

step_kernels() {
    require_env
    require_prefix
    test -f "$LOCK" || fail "lockfile is absent: $LOCK"
    test -f "$SOURCES" || fail "kernel URL map is absent: $SOURCES"
    : >"$HOSTED_PREFIX/kernels.env"
    mkdir -p "$CACHE_ROOT" || fail "cannot create $CACHE_ROOT"
    plan="$(mktemp)"
    python3 - "$LOCK" "$SOURCES" >"$plan" <<'EOF' || fail "kernel fetch plan failed"
import json
import sys
lock = json.load(open(sys.argv[1]))
sources = json.load(open(sys.argv[2]))
for lane in lock["lanes"]:
    for deb in lane["kernel_debs"]:
        url = sources.get(deb["file"])
        if not url:
            raise SystemExit("no reviewed URL for %s" % deb["file"])
        print("%s|%s|%s|%s" % (lane["release"], deb["file"], url, deb["sha256"]))
EOF
    while IFS='|' read -r release file url sha; do
        test -n "$release" && test -n "$file" && test -n "$url" && test -n "$sha" || fail "malformed fetch plan row"
        dest="$CACHE_ROOT/$release/$file"
        mkdir -p "$(dirname "$dest")"
        tmp="$(mktemp "$CACHE_ROOT/fetch.XXXXXX")"
        curl -fsSL --retry 3 "$url" -o "$tmp" || fail "download failed for $file"
        printf '%s  %s\n' "$sha" "$tmp" | sha256sum --strict -c - || fail "hash mismatch for $file"
        mv -- "$tmp" "$dest"
        printf 'kernel.%s.%s.sha256=%s\n' "$release" "$file" "$sha" >>"$HOSTED_PREFIX/kernels.env"
    done <"$plan"
    rm -f "$plan"
}

step_consumer() {
    require_env
    require_prefix
    command -v pixi >/dev/null || fail "pixi is missing for the consumer toolchain"
    consumer="$HOSTED_PREFIX/consumer"
    check_consumer_prefix "$REPO" "$consumer" || fail "consumer prefix is inside the checkout"
    test -f "$REPO/pixi.toml" && test -f "$REPO/pixi.lock" || fail "reviewed pixi manifests are absent"
    rm -rf "$consumer"
    mkdir -p "$consumer"
    cp "$REPO/pixi.toml" "$REPO/pixi.lock" "$consumer/"
    (cd "$consumer" && pixi install --frozen) || fail "consumer toolchain install failed"
    mojo="$consumer/.pixi/envs/default/bin/mojo"
    test -x "$mojo" || fail "consumer mojo is missing"
    {
        echo "consumer.prefix=$consumer"
        echo "consumer.mojo=$("$mojo" --version)"
    } >"$HOSTED_PREFIX/consumer.env"
}

step_profile() {
    require_prefix
    for receipt in kvm.env qemu.env vng.env kernels.env consumer.env; do
        test -f "$HOSTED_PREFIX/$receipt" || fail "missing $receipt; run the steps in order"
    done
    {
        echo "provisioner.sha256=$(sha256sum "$SCRIPT" | cut -d' ' -f1)"
        echo "repo.commit=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)"
        echo "runner.image=${ImageOS:-unknown} ${ImageVersion:-unknown}"
        for receipt in kvm.env qemu.env vng.env kernels.env consumer.env; do
            # Volatile observations stay in the receipt for humans but
            # never enter the digest: every lane must reproduce the
            # same profile from the same provisioned inputs.
            grep -v '^disk\.avail_kb=' "$HOSTED_PREFIX/$receipt" | sort
        done
    } >"$HOSTED_PREFIX/profile.txt"
    printf 'profile_sha256=%s\n' "$(sha256sum "$HOSTED_PREFIX/profile.txt" | cut -d' ' -f1)"
}

usage() {
    cat <<'EOF'
usage: HOSTED_PREFIX=<dir> hosted_provision.sh <probe|qemu|vng|kernels|consumer|profile|all>
Isolated GitHub-hosted qualification provisioning. Each step fails
closed and records a receipt under $HOSTED_PREFIX; profile binds
every receipt into profile_sha256.
EOF
}

main() {
    case "${1:-}" in
        --help|-h) usage ;;
        probe|qemu|vng|kernels|consumer|profile) "step_$1" ;;
        all) step_probe; step_qemu; step_vng; step_kernels; step_consumer; step_profile ;;
        *) usage >&2; return 2 ;;
    esac
}

if [[ "${HOSTED_PROVISION_SOURCED:-}" != "1" ]]; then
    main "$@"
fi
