# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Hermetic tests for the hosted KVM provisioner (ci/hosted_provision.sh).

Every test runs without network, sudo, pixi or a real KVM device: refusal
paths execute the shipped script, version and path gates call its
sourced functions, and the kernel fetch uses file:// locks. The positive
KVM probe is verified manually on a KVM host and by the qualifying run
itself, which fails closed without it.
"""
import json
import os
import subprocess

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(REPO_ROOT, "ci", "hosted_provision.sh")


def run_script(*args, cwd=None, env=None, timeout=120):
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(
        ["bash", SCRIPT, *args], cwd=cwd or REPO_ROOT, env=merged,
        capture_output=True, text=True, timeout=timeout)


def source_functions():
    """Source the script's gate functions without running its main flow."""
    probe = (
        "set -euo pipefail\n"
        f"HOSTED_PROVISION_SOURCED=1 source {SCRIPT}\n"
        "declare -F check_qemu_version check_vng_version check_consumer_prefix\n"
    )
    result = subprocess.run(
        ["bash", "-c", probe], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return result.stdout


def call_gate(function, *args):
    quoted = " ".join(f"'{arg}'" for arg in args)
    probe = (
        "set -euo pipefail\n"
        f"HOSTED_PROVISION_SOURCED=1 source {SCRIPT}\n"
        f"{function} {quoted}\n"
    )
    return subprocess.run(
        ["bash", "-c", probe], capture_output=True, text=True, timeout=30)


def test_provisioner_usage_lists_steps():
    result = run_script("--help")
    assert result.returncode == 0, result.stderr
    for step in ("probe", "qemu", "vng", "kernels", "consumer", "profile", "all"):
        assert step in result.stdout, result.stdout


NO_KVM_SHIM = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <sys/stat.h>
static int is_kvm(const char *path) {
    return path && strcmp(path, "/dev/kvm") == 0;
}
int stat(const char *path, struct stat *buf) {
    if (is_kvm(path)) { errno = ENOENT; return -1; }
    static int (*next_stat)(const char *, struct stat *) = 0;
    if (!next_stat) next_stat = dlsym(RTLD_NEXT, "stat");
    return next_stat(path, buf);
}
int fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
    if (is_kvm(path)) { errno = ENOENT; return -1; }
    static int (*next_fstatat)(int, const char *, struct stat *, int) = 0;
    if (!next_fstatat) next_fstatat = dlsym(RTLD_NEXT, "fstatat");
    return next_fstatat(dirfd, path, buf, flags);
}
int open(const char *path, int flags, ...) {
    if (is_kvm(path)) { errno = ENOENT; return -1; }
    static int (*next_open)(const char *, int, ...) = 0;
    if (!next_open) next_open = dlsym(RTLD_NEXT, "open");
    va_list args;
    va_start(args, flags);
    mode_t mode = va_arg(args, mode_t);
    va_end(args);
    return next_open(path, flags, mode);
}
int open64(const char *path, int flags, ...) {
    if (is_kvm(path)) { errno = ENOENT; return -1; }
    static int (*next_open64)(const char *, int, ...) = 0;
    if (!next_open64) next_open64 = dlsym(RTLD_NEXT, "open64");
    va_list args;
    va_start(args, flags);
    mode_t mode = va_arg(args, mode_t);
    va_end(args);
    return next_open64(path, flags, mode);
}
int openat(int dirfd, const char *path, int flags, ...) {
    if (is_kvm(path)) { errno = ENOENT; return -1; }
    static int (*next_openat)(int, const char *, int, ...) = 0;
    if (!next_openat) next_openat = dlsym(RTLD_NEXT, "openat");
    va_list args;
    va_start(args, flags);
    mode_t mode = va_arg(args, mode_t);
    va_end(args);
    return next_openat(dirfd, path, flags, mode);
}
"""


def test_probe_refuses_without_kvm(tmp_path):
    prefix = tmp_path / "prefix"
    env = {**os.environ, "HOSTED_PREFIX": str(prefix)}
    if os.path.exists("/dev/kvm"):
        shim_c = tmp_path / "no_kvm.c"
        shim_c.write_text(NO_KVM_SHIM)
        shim_so = tmp_path / "no_kvm.so"
        build = subprocess.run(
            ["cc", "-shared", "-fPIC", "-O2", "-o", str(shim_so), str(shim_c), "-ldl"],
            capture_output=True, text=True, timeout=120)
        assert build.returncode == 0, build.stderr
        env["LD_PRELOAD"] = str(shim_so)
    result = subprocess.run(
        ["bash", SCRIPT, "probe"], cwd=REPO_ROOT, capture_output=True,
        text=True, timeout=120, env=env)
    assert result.returncode != 0, result.stdout
    assert "kvm" in result.stderr.lower(), result.stderr
    assert not (prefix / "kvm.env").exists()


def test_qemu_version_gate_rejects_unexpected_releases():
    assert call_gate("check_qemu_version", "QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)").returncode == 0
    for bad in ("QEMU emulator version 10.2.2 (qemu-10.2.2-1.fc44)",
                "QEMU emulator version 7.2.0 (Debian 1:7.2+dfsg-7ubuntu1)",
                "not qemu at all",
                ""):
        result = call_gate("check_qemu_version", bad)
        assert result.returncode != 0, bad
        assert "qemu" in result.stderr.lower(), (bad, result.stderr)


def test_vng_version_gate_requires_exact_release():
    assert call_gate("check_vng_version", "virtme-ng 1.41", "virtme-ng 1.41").returncode == 0
    for bad in ("1.41", "v1.41", "virtme-ng 1.40", "virtme-ng 1.41.1", ""):
        result = call_gate("check_vng_version", bad, "virtme-ng 1.41")
        assert result.returncode != 0, bad


def test_consumer_prefix_must_leave_checkout(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    good = tmp_path / "consumer"
    assert call_gate("check_consumer_prefix", str(repo), str(good)).returncode == 0
    for bad in (str(repo), str(repo / "sub"), ""):
        result = call_gate("check_consumer_prefix", str(repo), bad)
        assert result.returncode != 0, bad


def _file_lock(directory, payload=b"kernel-bytes", digest=None):
    import hashlib

    deb = directory / "linux-image-test_1.0_amd64.deb"
    deb.write_bytes(payload)
    if digest is None:
        digest = hashlib.sha256(payload).hexdigest()
    lock = {
        "schema_version": 1,
        "lanes": [
            {
                "id": "v6.12-kvm",
                "release": "test-release",
                "kernel_debs": [{"file": deb.name, "sha256": digest}],
            }
        ],
    }
    lock_path = directory / "kernels.lock.json"
    lock_path.write_text(json.dumps(lock))
    sources_path = directory / "sources.json"
    sources_path.write_text(json.dumps({deb.name: deb.as_uri()}))
    return lock_path, sources_path, deb.name


def _kernel_env(prefix, lock, sources, cache):
    return {
        "HOSTED_PREFIX": str(prefix),
        "HOSTED_LOCK": str(lock),
        "HOSTED_KERNEL_SOURCES": str(sources),
        "HOSTED_CACHE_ROOT": str(cache),
    }


def test_kernels_fetch_verifies_hashes(tmp_path):
    prefix = tmp_path / "prefix"
    cache = tmp_path / "cache"
    lock, sources, name = _file_lock(tmp_path)
    result = run_script("kernels", env=_kernel_env(prefix, lock, sources, cache))
    assert result.returncode == 0, result.stderr
    assert (cache / "test-release" / name).is_file()
    assert (prefix / "kernels.env").is_file()


def test_kernels_fetch_refuses_tampered_bytes(tmp_path):
    prefix = tmp_path / "prefix"
    cache = tmp_path / "cache"
    lock, sources, _name = _file_lock(tmp_path, digest="0" * 64)
    result = run_script("kernels", env=_kernel_env(prefix, lock, sources, cache))
    assert result.returncode != 0, result.stdout
    assert "sha256" in result.stderr.lower() or "hash" in result.stderr.lower(), result.stderr


def test_kernels_fetch_refuses_missing_url(tmp_path):
    prefix = tmp_path / "prefix"
    cache = tmp_path / "cache"
    lock, _sources, name = _file_lock(tmp_path)
    empty_sources = tmp_path / "empty.json"
    empty_sources.write_text(json.dumps({}))
    result = run_script("kernels", env=_kernel_env(prefix, lock, empty_sources, cache))
    assert result.returncode != 0, result.stdout
    assert name in result.stderr, result.stderr


RECEIPTS = ("kvm.env", "qemu.env", "vng.env", "kernels.env", "consumer.env")


def _write_receipts(prefix, kernels_line):
    prefix.mkdir(parents=True, exist_ok=True)
    for receipt in RECEIPTS:
        (prefix / receipt).write_text("seed=1\n")
    (prefix / "kernels.env").write_text(kernels_line + "\n")


def test_profile_digest_is_deterministic_and_sensitive(tmp_path):
    first = tmp_path / "one"
    second = tmp_path / "two"
    _write_receipts(first, "kernel.line=abc123")
    _write_receipts(second, "kernel.line=abc123")
    one = run_script("profile", env={"HOSTED_PREFIX": str(first)})
    two = run_script("profile", env={"HOSTED_PREFIX": str(second)})
    assert one.returncode == 0, one.stderr
    assert two.returncode == 0, two.stderr
    assert one.stdout == two.stdout
    assert one.stdout.startswith("profile_sha256=")
    _write_receipts(second, "kernel.line=zzz999")
    three = run_script("profile", env={"HOSTED_PREFIX": str(second)})
    assert three.returncode == 0, three.stderr
    assert three.stdout != one.stdout


def test_profile_ignores_volatile_disk_observation(tmp_path):
    first = tmp_path / "one"
    second = tmp_path / "two"
    _write_receipts(first, "kernel.line=abc123")
    _write_receipts(second, "kernel.line=abc123")
    (first / "kvm.env").write_text("seed=1\ndisk.avail_kb=111\n")
    (second / "kvm.env").write_text("seed=1\ndisk.avail_kb=999\n")
    one = run_script("profile", env={"HOSTED_PREFIX": str(first)})
    two = run_script("profile", env={"HOSTED_PREFIX": str(second)})
    assert one.returncode == 0, one.stderr
    assert two.returncode == 0, two.stderr
    assert one.stdout == two.stdout


def test_profile_refuses_missing_receipt(tmp_path):
    prefix = tmp_path / "prefix"
    _write_receipts(prefix, "kernel.line=abc123")
    (prefix / "qemu.env").unlink()
    result = run_script("profile", env={"HOSTED_PREFIX": str(prefix)})
    assert result.returncode != 0, result.stdout
    assert "qemu.env" in result.stderr, result.stderr


def test_reviewed_sources_cover_every_lock_deb():
    lock = json.load(open(os.path.join(REPO_ROOT, "ci", "kernels.lock.json")))
    sources = json.load(open(os.path.join(REPO_ROOT, "ci", "hosted_kernel_sources.json")))
    names = {deb["file"] for lane in lock["lanes"] for deb in lane["kernel_debs"]}
    assert names, "lock pins no kernel debs"
    assert set(sources) == names, set(sources) ^ names
    for name, url in sources.items():
        assert url.startswith("https://kernel.ubuntu.com/~kernel-ppa/mainline/"), url
        assert url.endswith("/amd64/" + name), url


def test_bootstrap_refuses_missing_prefix():
    result = run_script("probe", env={"HOSTED_PREFIX": ""})
    assert result.returncode != 0, result.stdout
    assert "HOSTED_PREFIX" in result.stderr, result.stderr
