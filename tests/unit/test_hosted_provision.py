# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Hermetic tests for the hosted kernel lane: ci/hosted_provision.sh
and .github/workflows/kernel.yml.

Every test runs without network, sudo, pixi or a real KVM device: refusal
paths execute the shipped script, version and path gates call its
sourced functions, and the kernel fetch uses file:// locks. The positive
KVM probe is verified by the kernel workflow itself, which fails
without it.
"""
import json
import os
import re
import shutil
import subprocess

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(REPO_ROOT, "ci", "hosted_provision.sh")
WORKFLOW = os.path.join(REPO_ROOT, ".github", "workflows", "kernel.yml")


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
        "declare -F check_qemu_version check_vng_version check_prefix\n"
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
    for step in ("probe", "qemu", "vng", "python", "kernels", "tools", "toolchain", "boot", "env", "all"):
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


def test_prefix_must_leave_checkout(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    good = tmp_path / "consumer"
    assert call_gate("check_prefix", str(repo), str(good)).returncode == 0
    for bad in (str(repo), str(repo / "sub"), ""):
        result = call_gate("check_prefix", str(repo), bad)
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
        "HOSTED_DOWNLOADS": str(prefix.parent / "downloads"),
        "PATH": "%s:%s" % (_dpkg_stub(prefix.parent), os.environ["PATH"]),
    }


def _dpkg_stub(directory):
    """The fixture debs are plain bytes; only the call matters here."""
    stub = directory / "stub"
    stub.mkdir(exist_ok=True)
    (stub / "dpkg").write_text('#!/bin/sh\ntest "$1" = -x && touch "$3/unpacked"\n')
    (stub / "dpkg").chmod(0o755)
    return stub


def test_kernels_fetch_verifies_hashes(tmp_path):
    prefix = tmp_path / "prefix"
    cache = tmp_path / "cache"
    lock, sources, name = _file_lock(tmp_path)
    result = run_script("kernels", env=_kernel_env(prefix, lock, sources, cache))
    assert result.returncode == 0, result.stderr
    lane = cache / "test-release" / "amd64"
    assert (lane / name).is_file() and (lane / "unpacked").exists()


def test_restored_download_is_checked_again(tmp_path):
    lock, sources, name = _file_lock(tmp_path)
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    cache = tmp_path / "cache"
    env = _kernel_env(tmp_path / "prefix", lock, sources, cache)
    # Without a source the only way to pass is the restored file.
    (tmp_path / name).rename(downloads / name)
    assert run_script("kernels", env=env).returncode == 0
    (downloads / name).write_bytes(b"corrupt")
    shutil.rmtree(cache)
    result = run_script("kernels", env=env)
    assert result.returncode != 0, result.stdout
    assert "hash mismatch" in result.stderr, result.stderr
    assert not cache.exists(), "a refused file reached the kernel cache"


def test_kernels_step_fetches_only_the_named_lanes(tmp_path):
    lock, sources, _name = _file_lock(tmp_path)
    env = _kernel_env(tmp_path / "prefix", lock, sources, tmp_path / "cache")
    assert run_script("kernels", "v6.12-kvm", env=env).returncode == 0
    result = run_script("kernels", "v9-kvm", env=env)
    assert result.returncode != 0 and "v9-kvm" in result.stderr, result.stderr


def test_boot_refuses_an_emulated_lane(tmp_path):
    result = run_script("boot", "v6.12-tcg", env={"HOSTED_PREFIX": str(tmp_path / "prefix")})
    assert result.returncode != 0, result.stdout
    assert "does not use KVM" in result.stderr, result.stderr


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


def _workflow():
    with open(WORKFLOW, encoding="utf-8") as handle:
        return handle.read()


def test_kernel_workflow_is_only_called_or_dispatched():
    text = _workflow()
    triggers = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    assert re.findall(r"^  (\w+):", triggers, re.M) == ["workflow_call", "workflow_dispatch"]
    # Read access and no secrets: it runs the code of pull requests.
    assert re.findall(r"permissions:\n((?: +.*\n)+)", text) == ["  contents: read\n"]
    assert "secrets" not in text and "github.token" not in text
    assert text.count("persist-credentials: false") == text.count("actions/checkout@")
    uses = re.findall(r"uses: *(.*)", text)
    assert uses
    for line in uses:
        assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+", line), line


def test_kernel_workflow_cannot_pass_without_every_result():
    text = _workflow()
    shard, result = text.split("  kernel-result:\n", 1)
    assert "continue-on-error" not in text
    # Without pipefail the merge would pass on the exit code of tee.
    assert "defaults:\n  run:\n    shell: bash\n" in text
    count = len(re.search(r"shard: \[([\d, ]+)\]", shard).group(1).split(","))
    assert "SHARD: ${{ matrix.shard }}/%d\n" % count in shard
    assert '--gating --shard "$SHARD"' in shard and "--suite" not in text
    assert 'boot "$LANE"' in shard and shard.count("if:") == 1
    # A failed or skipped shard must fail this job, not skip it.
    assert "name: kernel-result\n    needs: shard\n    if: always()\n" in result
    assert "SHARDS: ${{ needs.shard.result }}" in result
    assert re.search(
        r'- name: require every shard\n +if: always\(\)\n +run: \|\n'
        r' +echo .*\n +test "\$SHARDS" = success\n', result)
    for flag in ("--gating", "--expect-lanes", "--expect-commit"):
        assert flag in result, flag
    assert re.search(r"name: kernel-report\n +path: kernel-report/\n +if-no-files-found: error", result)
