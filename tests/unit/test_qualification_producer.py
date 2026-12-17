# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Offline producer-to-consumer compatibility for release qualification.

Every test drives ci/qualification_producer.py as a subprocess against
fixture inputs and asserts exact outputs or precise refusals. Matrix
boards here are hand-built fixtures that exercise the producer's
assembly and the shared consumer checks; they never stand in for a
real qualification run and are labeled as simulations where they
could be mistaken for one.
"""
import importlib.util
import json
import os
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PRODUCER = os.path.join(REPO_ROOT, "ci", "qualification_producer.py")

_spec = importlib.util.spec_from_file_location(
    "release_attestation", os.path.join(REPO_ROOT, "ci", "release_attestation.py"))
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)

COMMIT = "e02d782b5666e4ac7a7c896aa740c68843d16f54"
PROFILE = "ab" * 32
REF = "refs/heads/release/qualification"
KERNEL = "6.12.0-061200-generic"


def run_producer(*args, cwd=None, env=None, timeout=120):
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(
        [sys.executable, PRODUCER, *args], cwd=cwd or REPO_ROOT,
        capture_output=True, text=True, timeout=timeout, env=merged)


def write(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return str(path)


def test_lanes_doc_maps_cache_debs(tmp_path):
    cache = tmp_path / "cache"
    deb_dir = cache / "v6.12.0-061200-generic"
    deb_dir.mkdir(parents=True)
    image = deb_dir / "linux-image-test_amd64.deb"
    image.write_bytes(b"image-bytes")
    import hashlib

    lock = {
        "lanes": [
            {
                "id": "v6.12-kvm",
                "release": "v6.12.0-061200-generic",
                "kernel_release": KERNEL,
                "accelerator": "kvm",
                "vng_argv_prefix": ["vng", "--run", "v6.12.0-061200-generic"],
                "kernel_debs": [
                    {"file": image.name, "sha256": hashlib.sha256(b"image-bytes").hexdigest()}
                ],
            }
        ]
    }
    lock_path = write(tmp_path / "lock.json", lock)
    out = tmp_path / "lanes.json"
    result = run_producer("lanes-doc", "--lock", lock_path,
                          "--cache-root", str(cache), "--out", str(out))
    assert result.returncode == 0, result.stderr
    doc = json.loads(out.read_text())
    assert doc == {
        "lanes": [
            {
                "id": "v6.12-kvm",
                "release": "v6.12.0-061200-generic",
                "kernel_release": KERNEL,
                "accelerator": "kvm",
                "vng_argv_prefix": ["vng", "--run", "v6.12.0-061200-generic"],
                "debs": [str(image)],
            }
        ]
    }


def test_lanes_doc_refuses_tampered_deb(tmp_path):
    cache = tmp_path / "cache"
    deb_dir = cache / "rel"
    deb_dir.mkdir(parents=True)
    (deb_dir / "a.deb").write_bytes(b"tampered")
    lock = {
        "lanes": [
            {
                "id": "lane",
                "release": "rel",
                "kernel_release": KERNEL,
                "accelerator": "kvm",
                "vng_argv_prefix": ["vng", "--run", "rel"],
                "kernel_debs": [{"file": "a.deb", "sha256": "0" * 64}],
            }
        ]
    }
    lock_path = write(tmp_path / "lock.json", lock)
    result = run_producer("lanes-doc", "--lock", lock_path,
                          "--cache-root", str(cache),
                          "--out", str(tmp_path / "lanes.json"))
    assert result.returncode != 0, result.stdout
    assert "a.deb" in result.stderr, result.stderr


def test_lanes_doc_refuses_missing_and_ambiguous_debs(tmp_path):
    cache = tmp_path / "cache"
    (cache / "rel").mkdir(parents=True)
    lock = {
        "lanes": [
            {
                "id": "lane",
                "release": "rel",
                "kernel_release": KERNEL,
                "accelerator": "kvm",
                "vng_argv_prefix": ["vng", "--run", "rel"],
                "kernel_debs": [{"file": "a.deb", "sha256": "0" * 64}],
            }
        ]
    }
    lock_path = write(tmp_path / "lock.json", lock)
    missing = run_producer("lanes-doc", "--lock", lock_path,
                           "--cache-root", str(cache),
                           "--out", str(tmp_path / "lanes.json"))
    assert missing.returncode != 0, missing.stdout
    assert "a.deb" in missing.stderr, missing.stderr
    (cache / "rel" / "a.deb").write_bytes(b"one")
    subdir = cache / "rel" / "nested"
    subdir.mkdir()
    (subdir / "a.deb").write_bytes(b"two")
    ambiguous = run_producer("lanes-doc", "--lock", lock_path,
                             "--cache-root", str(cache),
                             "--out", str(tmp_path / "lanes.json"))
    assert ambiguous.returncode != 0, ambiguous.stdout
    assert "a.deb" in ambiguous.stderr, ambiguous.stderr


def _candidate_lock():
    return {
        "schema_version": 1,
        "license": "Apache-2.0 WITH LLVM-exception",
        "status": "bootstrap",
        "generated_by": "bootstrap record",
        "notes": ["candidate"],
        "lanes": [{"id": "v6.12-kvm"}],
        "runner": {"version": "virtme-ng 1.41"},
        "distribution": {"emulator": {"kind": "debian-package"}},
    }


def _reviewed_lock():
    lock = _candidate_lock()
    lock["status"] = "release-approved"
    lock["generated_by"] = "reviewed by the owner on 2026-12-17"
    lock["notes"] = ["reviewed"]
    return lock


def test_lock_compare_accepts_matching_pins(tmp_path):
    candidate = write(tmp_path / "candidate.json", _candidate_lock())
    committed = write(tmp_path / "committed.json", _reviewed_lock())
    result = run_producer("lock-compare", "--candidate", candidate, "--committed", committed)
    assert result.returncode == 0, result.stderr


def test_lock_compare_refuses_absent_committed(tmp_path):
    candidate = write(tmp_path / "candidate.json", _candidate_lock())
    result = run_producer("lock-compare", "--candidate", candidate,
                          "--committed", str(tmp_path / "missing.json"))
    assert result.returncode == 2, result.stdout
    assert "absent" in result.stderr, result.stderr


def test_lock_compare_refuses_pin_drift(tmp_path):
    candidate = write(tmp_path / "candidate.json", _candidate_lock())
    drifted = _reviewed_lock()
    drifted["runner"]["version"] = "virtme-ng 1.42"
    committed = write(tmp_path / "committed.json", drifted)
    result = run_producer("lock-compare", "--candidate", candidate, "--committed", committed)
    assert result.returncode == 1, result.stdout
    assert "runner" in result.stderr, result.stderr


def _stub_lock_refresh(path, exit_code=0):
    path.write_text(
        "#!/bin/bash\n"
        'printf "%s\\n" "$@" > "$STUB_ARGV"\n'
        'echo "{}" > "$STUB_OUT"\n'
        'echo "{}" > "$STUB_REPORT"\n'
        f"exit {exit_code}\n"
    )
    path.chmod(0o755)
    return str(path)


def test_lock_candidate_maps_arguments(tmp_path):
    stub = _stub_lock_refresh(tmp_path / "refresh")
    argv_file = tmp_path / "argv.txt"
    out = tmp_path / "candidate.json"
    report = tmp_path / "report.json"
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").write_text("#!/bin/bash\necho /fake/site-packages\n")
    (venv / "bin" / "python").chmod(0o755)
    for name in ("vng", "virtme-run"):
        (venv / "bin" / name).write_text("#!/bin/bash\ntrue\n")
        (venv / "bin" / name).chmod(0o755)
    cache = tmp_path / "cache"
    deb_dir = cache / "rel"
    deb_dir.mkdir(parents=True)
    (deb_dir / "a.deb").write_bytes(b"deb")
    import hashlib

    lock = {
        "lanes": [
            {
                "id": "v6.12-kvm",
                "release": "rel",
                "kernel_release": KERNEL,
                "accelerator": "kvm",
                "vng_argv_prefix": ["vng", "--run", "rel"],
                "kernel_debs": [
                    {"file": "a.deb", "sha256": hashlib.sha256(b"deb").hexdigest()}
                ],
            }
        ]
    }
    lock_path = write(tmp_path / "lock.json", lock)
    env = {
        "STUB_ARGV": str(argv_file),
        "STUB_OUT": str(out),
        "STUB_REPORT": str(report),
    }
    result = run_producer(
        "lock-candidate", "--lock-refresh", stub, "--venv", str(venv),
        "--qemu", "/usr/bin/qemu-system-x86_64", "--qemu-binary", "qemu-system-x86_64",
        "--lock", lock_path, "--cache-root", str(cache),
        "--out", str(out), "--report", str(report), env=env)
    assert result.returncode == 0, result.stderr
    argv = argv_file.read_text().splitlines()
    assert argv[0] == "generate", argv
    assert "--kind" in argv and "kernels" in argv
    assert argv[argv.index("--vng") + 1] == str(venv / "bin" / "vng")
    assert argv[argv.index("--virtme-run") + 1] == str(venv / "bin" / "virtme-run")
    assert argv[argv.index("--qemu") + 1] == "/usr/bin/qemu-system-x86_64"
    assert argv[argv.index("--qemu-binary") + 1] == "qemu-system-x86_64"
    assert argv[argv.index("--module-root") + 1] == "/fake/site-packages"
    assert argv[argv.index("--first-party") + 1] == "virtme_ng,virtme"
    assert argv[argv.index("--runner-kind") + 1] == "pip-venv"
    assert argv[argv.index("--emulator-kind") + 1] == "debian-package"
    lanes_doc = json.loads(open(argv[argv.index("--lanes") + 1]).read())
    assert lanes_doc["lanes"][0]["debs"] == [str(deb_dir / "a.deb")]


def test_lock_candidate_propagates_generator_failure(tmp_path):
    stub = _stub_lock_refresh(tmp_path / "refresh", exit_code=3)
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").write_text("#!/bin/bash\necho /fake/site-packages\n")
    (venv / "bin" / "python").chmod(0o755)
    for name in ("vng", "virtme-run"):
        (venv / "bin" / name).write_text("#!/bin/bash\ntrue\n")
        (venv / "bin" / name).chmod(0o755)
    cache = tmp_path / "cache"
    (cache / "rel").mkdir(parents=True)
    lock = {"lanes": []}
    lock_path = write(tmp_path / "lock.json", lock)
    env = {
        "STUB_ARGV": str(tmp_path / "argv.txt"),
        "STUB_OUT": str(tmp_path / "candidate.json"),
        "STUB_REPORT": str(tmp_path / "report.json"),
    }
    result = run_producer(
        "lock-candidate", "--lock-refresh", stub, "--venv", str(venv),
        "--qemu", "/usr/bin/qemu-system-x86_64", "--qemu-binary", "qemu-system-x86_64",
        "--lock", lock_path, "--cache-root", str(cache),
        "--out", str(tmp_path / "candidate.json"),
        "--report", str(tmp_path / "report.json"), env=env)
    assert result.returncode != 0, result.stdout


def _task_log(directory, lane, modules, passed, exit_code=0, failed_modules=None):
    summary = {
        "lane": lane, "modules": modules, "selected_nodes": 100,
        "observed_nodes": 100, "passed": passed, "exit": exit_code,
    }
    if failed_modules:
        summary["failed_modules"] = failed_modules
    (directory / f"{lane}.log").write_text(
        "lane output line\n" + json.dumps(summary) + "\n")


def test_host_json_assembles_from_task_logs(tmp_path):
    tasks = tmp_path / "tasks"
    tasks.mkdir()
    for lane, modules in (("unit", 20), ("compiler", 84), ("package", 12), ("smoke", 6)):
        _task_log(tasks, lane, modules, modules)
    out = tmp_path / "host.json"
    result = run_producer("host-json", "--tasks", str(tasks), "--profile", PROFILE,
                          "--commit", COMMIT, "--out", str(out))
    assert result.returncode == 0, result.stderr
    assert json.loads(out.read_text()) == {
        "schema": "mojobpf-host-qualification/v1",
        "commit": COMMIT,
        "profile_sha256": PROFILE,
        "runner_environment": "github-hosted",
        "lanes": {
            lane: {"task": f"test-{lane}", "exit_code": 0, "passed": modules,
                   "failed": 0, "skipped": 0}
            for lane, modules in (("unit", 20), ("compiler", 84),
                                  ("package", 12), ("smoke", 6))
        },
    }


def test_host_json_refuses_failed_or_empty_lanes(tmp_path):
    tasks = tmp_path / "tasks"
    tasks.mkdir()
    _task_log(tasks, "unit", 20, 20)
    _task_log(tasks, "compiler", 84, 83, exit_code=1,
              failed_modules={"tests/unit/test_x.py": {"failed": 1}})
    _task_log(tasks, "package", 12, 12)
    _task_log(tasks, "smoke", 6, 6)
    failed = run_producer("host-json", "--tasks", str(tasks), "--profile", PROFILE,
                          "--commit", COMMIT, "--out", str(tmp_path / "host.json"))
    assert failed.returncode != 0, failed.stdout
    assert "compiler" in failed.stderr, failed.stderr
    _task_log(tasks, "compiler", 84, 0, exit_code=0)
    empty = run_producer("host-json", "--tasks", str(tasks), "--profile", PROFILE,
                         "--commit", COMMIT, "--out", str(tmp_path / "host.json"))
    assert empty.returncode != 0, empty.stdout
    _task_log(tasks, "compiler", 84, 84)
    (tasks / "smoke.log").unlink()
    missing = run_producer("host-json", "--tasks", str(tasks), "--profile", PROFILE,
                           "--commit", COMMIT, "--out", str(tmp_path / "host.json"))
    assert missing.returncode != 0, missing.stdout
    assert "smoke" in missing.stderr, missing.stderr


def _good_verify_result(accelerator):
    return {
        "runner": {"release": "v6.12.0-061200-generic", "accelerator": accelerator},
        "guest": {"kernel": KERNEL, "kernel_expected": KERNEL},
        "load": {"attempted": True, "exit": 0},
        "unload": {"attempted": True, "ok": True, "pin_absent": True},
        "cleanup": {"staging_removed": True, "kept": False, "error": None},
        "child": {"exit": 0, "timed_out": False},
    }


def _stub_mojobpf(path, result, exit_code=0):
    path.write_text(
        "#!/bin/bash\n"
        "out=''\n"
        "while [ $# -gt 0 ]; do\n"
        "  if [ \"$1\" = '--output' ]; then out=\"$2\"; shift 2; else shift; fi\n"
        "done\n"
        f"cat > \"$out\" <<'JSON'\n{json.dumps(result)}\nJSON\n"
        f"exit {exit_code}\n"
    )
    path.chmod(0o755)
    return str(path)


def test_run_verify_normalizes_leg(tmp_path):
    mojobpf = _stub_mojobpf(tmp_path / "mojobpf", _good_verify_result("tcg"))
    out = tmp_path / "leg.json"
    result = run_producer(
        "run-verify", "--mojobpf", mojobpf, "--object", "counter.bpf.o",
        "--release", "v6.12.0-061200-generic", "--accelerator", "tcg",
        "--lock", "hosted.json", "--vng", "vng", "--out", str(out))
    assert result.returncode == 0, result.stderr
    assert json.loads(out.read_text()) == {
        "observed_accelerator": "tcg",
        "exit_code": 0,
        "kernel_verified": True,
        "kernel_release": KERNEL,
        "load_verified": True,
        "unload_verified": True,
        "cleanup_verified": True,
    }


def test_run_verify_refuses_bad_result(tmp_path):
    cases = []
    bad_exit = _good_verify_result("kvm")
    bad_exit["child"]["exit"] = 1
    cases.append(bad_exit)
    bad_kernel = _good_verify_result("kvm")
    bad_kernel["guest"]["kernel"] = "6.6.0-060600-generic"
    cases.append(bad_kernel)
    bad_load = _good_verify_result("kvm")
    bad_load["load"]["exit"] = 1
    cases.append(bad_load)
    bad_unload = _good_verify_result("kvm")
    bad_unload["unload"]["pin_absent"] = False
    cases.append(bad_unload)
    bad_cleanup = _good_verify_result("kvm")
    bad_cleanup["cleanup"]["staging_removed"] = False
    cases.append(bad_cleanup)
    swapped = _good_verify_result("tcg")
    cases.append(swapped)
    for index, bad in enumerate(cases):
        mojobpf = _stub_mojobpf(tmp_path / f"mojobpf-{index}", bad)
        result = run_producer(
            "run-verify", "--mojobpf", mojobpf, "--object", "counter.bpf.o",
            "--release", "v6.12.0-061200-generic", "--accelerator", "kvm",
            "--lock", "hosted.json", "--vng", "vng",
            "--out", str(tmp_path / f"leg-{index}.json"))
        assert result.returncode != 0, (index, result.stdout)


def _guest_output(values=(3, 8), cpu="Intel(R) Core(TM) i7-8565U", returns=(2, 2)):
    first, second = values
    lines = [
        "== cpu ==",
        f"model name\t: {cpu}",
        "== load ==",
        "== run x3 ==",
        f"Return value: {returns[0]}, duration (average): 387ns",
        "== map after x3 ==",
        json.dumps([{"key": ["0x00"] * 4,
                     "value": [f"0x{first:02x}"] + ["0x00"] * 7}]),
        "== run x5 ==",
        f"Return value: {returns[1]}, duration (average): 267ns",
        "== map after x5 ==",
        json.dumps([{"key": ["0x00"] * 4,
                     "value": [f"0x{second:02x}"] + ["0x00"] * 7}]),
        "== unload ==",
    ]
    return "\n".join(lines) + "\n"


def _stub_vng(path, output, exit_code=0):
    path.write_text(
        "#!/bin/bash\n"
        f"printf '%s\\n' \"$@\" > '{path}.argv'\n"
        f"cat <<'OUTPUT'\n{output}OUTPUT\n"
        f"exit {exit_code}\n"
    )
    path.chmod(0o755)
    return str(path)


def _packet_lock(path):
    return write(path, {
        "lanes": [
            {"id": "v6.12-kvm", "accelerator": "kvm",
             "vng_argv_prefix": ["vng", "--run", "v6.12.0-061200-generic"]}
        ]
    })


def test_run_packets_reads_exact_values(tmp_path):
    vng = _stub_vng(tmp_path / "vng", _guest_output())
    lock = _packet_lock(tmp_path / "lock.json")
    out = tmp_path / "packets.json"
    result = run_producer(
        "run-packets", "--vng", vng, "--lock", lock, "--lane", "v6.12-kvm",
        "--script", "run.sh", "--qsdir", str(tmp_path), "--object", "counter.bpf.o",
        "--pin", "/sys/fs/bpf/qs-counter", "--map", "mojobpf_map0",
        "--repeats", "3,5", "--out", str(out))
    assert result.returncode == 0, result.stderr
    assert json.loads(out.read_text()) == {
        "repeats": [3, 5],
        "map": "mojobpf_map0",
        "values": [3, 8],
        "cpu": "Intel(R) Core(TM) i7-8565U",
        "returns": [2, 2],
    }


def test_run_packets_passes_map_and_repeats_to_guest(tmp_path):
    vng = _stub_vng(tmp_path / "vng", _guest_output())
    lock = _packet_lock(tmp_path / "lock.json")
    result = run_producer(
        "run-packets", "--vng", vng, "--lock", lock, "--lane", "v6.12-kvm",
        "--script", "run.sh", "--qsdir", str(tmp_path), "--object", "counter.bpf.o",
        "--pin", "/sys/fs/bpf/qs-counter", "--map", "mojobpf_map0",
        "--repeats", "3,5", "--out", str(tmp_path / "packets.json"))
    assert result.returncode == 0, result.stderr
    with open(vng + ".argv", encoding="utf-8") as handle:
        argv = handle.read().splitlines()
    assert "--exec" in argv
    assert argv[argv.index("--exec") + 1] == (
        "bash run.sh %s counter.bpf.o /sys/fs/bpf/qs-counter mojobpf_map0 3 5" % tmp_path)


def test_run_packets_quotes_guest_paths(tmp_path):
    qsdir = tmp_path / "q s"
    qsdir.mkdir()
    vng = _stub_vng(tmp_path / "vng", _guest_output())
    lock = _packet_lock(tmp_path / "lock.json")
    result = run_producer(
        "run-packets", "--vng", vng, "--lock", lock, "--lane", "v6.12-kvm",
        "--script", "run.sh", "--qsdir", str(qsdir), "--object", "counter.bpf.o",
        "--pin", "/sys/fs/bpf/qs-counter", "--map", "mojobpf_map0",
        "--repeats", "3,5", "--out", str(tmp_path / "packets.json"))
    assert result.returncode == 0, result.stderr
    with open(vng + ".argv", encoding="utf-8") as handle:
        argv = handle.read().splitlines()
    assert argv[argv.index("--exec") + 1] == (
        "bash run.sh '%s' counter.bpf.o /sys/fs/bpf/qs-counter mojobpf_map0 3 5" % qsdir)


def test_run_packets_refuses_empty_map(tmp_path):
    vng = _stub_vng(tmp_path / "vng", _guest_output())
    lock = _packet_lock(tmp_path / "lock.json")
    result = run_producer(
        "run-packets", "--vng", vng, "--lock", lock, "--lane", "v6.12-kvm",
        "--script", "run.sh", "--qsdir", str(tmp_path), "--object", "counter.bpf.o",
        "--pin", "/sys/fs/bpf/qs-counter", "--map", "",
        "--repeats", "3,5", "--out", str(tmp_path / "packets.json"))
    assert result.returncode != 0, result.stdout
    assert "no map" in result.stderr


def test_run_packets_refuses_bad_evidence(tmp_path):
    lock = _packet_lock(tmp_path / "lock.json")
    bad_outputs = [
        _guest_output(cpu="QEMU Virtual CPU version 2.5+"),
        _guest_output(returns=(2, 1)),
        "== cpu ==\nmodel name\t: x\n",
    ]
    for index, output in enumerate(bad_outputs):
        vng = _stub_vng(tmp_path / f"vng-{index}", output)
        result = run_producer(
            "run-packets", "--vng", vng, "--lock", lock, "--lane", "v6.12-kvm",
            "--script", "run.sh", "--qsdir", str(tmp_path), "--object", "counter.bpf.o",
            "--pin", "/sys/fs/bpf/qs-counter", "--map", "mojobpf_map0",
            "--repeats", "3,5", "--out", str(tmp_path / f"packets-{index}.json"))
        assert result.returncode != 0, (index, result.stdout)


def test_run_packets_refuses_tcg_lane(tmp_path):
    vng = _stub_vng(tmp_path / "vng", _guest_output())
    lock = write(tmp_path / "lock.json", {
        "lanes": [
            {"id": "v6.12-tcg", "accelerator": "tcg",
             "vng_argv_prefix": ["vng", "--run", "v6.12.0-061200-generic", "--disable-kvm"]}
        ]
    })
    result = run_producer(
        "run-packets", "--vng", vng, "--lock", lock, "--lane", "v6.12-tcg",
        "--script", "run.sh", "--qsdir", str(tmp_path), "--object", "counter.bpf.o",
        "--pin", "/sys/fs/bpf/qs-counter", "--map", "mojobpf_map0",
        "--repeats", "3,5", "--out", str(tmp_path / "packets.json"))
    assert result.returncode != 0, result.stdout
    assert "kvm" in result.stderr.lower(), result.stderr


def _leg(accelerator):
    return {
        "observed_accelerator": accelerator,
        "exit_code": 0,
        "kernel_verified": True,
        "kernel_release": KERNEL,
        "load_verified": True,
        "unload_verified": True,
        "cleanup_verified": True,
    }


def _packets():
    return {"repeats": [3, 5], "map": "mojobpf_map0", "values": [3, 8],
            "cpu": "Intel(R) Core(TM) i7-8565U", "returns": [2, 2]}


def test_quickstart_json_merges_legs(tmp_path):
    tcg = write(tmp_path / "tcg.json", _leg("tcg"))
    kvm = write(tmp_path / "kvm.json", _leg("kvm"))
    packets = write(tmp_path / "packets.json", _packets())
    out = tmp_path / "guest-quickstart.json"
    result = run_producer("quickstart-json", "--tcg", tcg, "--kvm", kvm,
                          "--packets", packets, "--profile", PROFILE,
                          "--commit", COMMIT, "--out", str(out))
    assert result.returncode == 0, result.stderr
    assert json.loads(out.read_text()) == {
        "schema": "mojobpf-guest-quickstart/v1",
        "commit": COMMIT,
        "profile_sha256": PROFILE,
        "runner_environment": "github-hosted",
        "checks": {
            "tcg": _leg("tcg"),
            "kvm": {**_leg("kvm"), "packets_observed": 8,
                    "packet_runs": [
                        {"repeat": 3, "map": "mojobpf_map0", "value": 3},
                        {"repeat": 5, "map": "mojobpf_map0", "value": 8}]},
        },
    }


def test_quickstart_json_refuses_inconsistent_evidence(tmp_path):
    other = _leg("kvm")
    other["kernel_release"] = "6.6.0-060600-generic"
    tcg = write(tmp_path / "tcg.json", _leg("tcg"))
    kvm = write(tmp_path / "kvm.json", other)
    packets = write(tmp_path / "packets.json", _packets())
    out = tmp_path / "guest-quickstart.json"
    kernels = run_producer("quickstart-json", "--tcg", tcg, "--kvm", kvm,
                           "--packets", packets, "--profile", PROFILE,
                           "--commit", COMMIT, "--out", str(out))
    assert kernels.returncode != 0, kernels.stdout
    bad_packets = _packets()
    bad_packets["values"] = [3, 7]
    packets = write(tmp_path / "packets.json", bad_packets)
    kvm = write(tmp_path / "kvm.json", _leg("kvm"))
    values = run_producer("quickstart-json", "--tcg", tcg, "--kvm", kvm,
                          "--packets", packets, "--profile", PROFILE,
                          "--commit", COMMIT, "--out", str(out))
    assert values.returncode != 0, values.stdout


def _payloads(directory, host, quickstart, board):
    write(directory / "host.json", host)
    write(directory / "guest-quickstart.json", quickstart)
    write(directory / "matrix-report.json", board)
    return str(directory)


def _good_host():
    return {
        "schema": "mojobpf-host-qualification/v1",
        "commit": COMMIT,
        "profile_sha256": PROFILE,
        "runner_environment": "github-hosted",
        "lanes": {
            lane: {"task": f"test-{lane}", "exit_code": 0, "passed": 10,
                   "failed": 0, "skipped": 0}
            for lane in ("unit", "compiler", "package", "smoke")
        },
    }


def _good_quickstart():
    tcg = dict(_leg("tcg"))
    kvm = dict(_leg("kvm"))
    kvm["packets_observed"] = 8
    kvm["packet_runs"] = [
        {"repeat": 3, "map": "mojobpf_map0", "value": 3},
        {"repeat": 5, "map": "mojobpf_map0", "value": 8},
    ]
    return {
        "schema": "mojobpf-guest-quickstart/v1",
        "commit": COMMIT,
        "profile_sha256": PROFILE,
        "runner_environment": "github-hosted",
        "checks": {"tcg": tcg, "kvm": kvm},
    }


def _good_board():
    lanes = [
        {"id": lane, "accelerator": "kvm",
         "release": lane.removesuffix("-kvm"),
         "kernel_release": kernel}
        for lane, kernel in release.LANES.items()
    ]
    return {
        "tool": "run_vm_tests",
        "commit": COMMIT,
        "runner": {"name": "vng"},
        "python": {"version": "3.12"},
        "consumer_path": ["/opt/consumer/bin"],
        "merged_from": [f"simulated-shard-{lane}" for lane in release.LANES],
        "scope": sorted(release.SUITES),
        "lanes": lanes,
        "results": [
            {"lane": lane, "suite": suite, "commit": COMMIT,
             "release": lane.removesuffix("-kvm"),
             "outcome": "pass", "verdict": "PASS", "exit_code": 0,
             "passes": 10, "failures": 0, "envfailures": 0,
             "timed_out": False, "kill_residue": [],
             "run_id": "simulated-offline-run", "plan_hash": "cd" * 32}
            for lane in release.LANES
            for suite in release.SUITES
        ],
    }


def test_envelope_binds_payloads(tmp_path):
    payloads = tmp_path / "payloads"
    payloads.mkdir(parents=True)
    host = _good_host()
    quickstart = _good_quickstart()
    board = _good_board()
    _payloads(payloads, host, quickstart, board)
    out = tmp_path / "qualification.json"
    result = run_producer(
        "envelope", "--dir", str(payloads), "--commit", COMMIT,
        "--run-id", "57", "--attempt", "2", "--profile", PROFILE,
        "--ref", REF, "--required-ref", REF, "--out", str(out))
    assert result.returncode == 0, result.stderr
    envelope = json.loads(out.read_text())
    assert envelope["schema"] == "mojobpf-release-qualification/v1"
    assert envelope["commit"] == COMMIT
    assert envelope["run_id"] == 57
    assert envelope["run_attempt"] == 2
    assert envelope["profile_sha256"] == PROFILE
    assert envelope["protected_ref"] is True
    assert set(envelope["files"]) == {
        "matrix-report.json", "host.json", "guest-quickstart.json"}
    import hashlib

    for name, digest in envelope["files"].items():
        assert digest == hashlib.sha256((payloads / name).read_bytes()).hexdigest()


def test_envelope_refuses_bad_inputs(tmp_path):
    payloads = tmp_path / "payloads"
    payloads.mkdir(parents=True)
    _payloads(payloads, _good_host(), _good_quickstart(), _good_board())
    base = ["envelope", "--dir", str(payloads), "--commit", COMMIT,
            "--run-id", "57", "--attempt", "2", "--profile", PROFILE,
            "--ref", REF, "--required-ref", REF,
            "--out", str(tmp_path / "qualification.json")]
    (payloads / "extra.txt").write_text("unexpected")
    extra = run_producer(*base)
    assert extra.returncode != 0, extra.stdout
    (payloads / "extra.txt").unlink()
    (payloads / "host.json").unlink()
    missing = run_producer(*base)
    assert missing.returncode != 0, missing.stdout
    write(payloads / "host.json", _good_host())
    ref_args = list(base)
    ref_args[ref_args.index("--ref") + 1] = "refs/heads/main"
    wrong_ref = run_producer(*ref_args)
    assert wrong_ref.returncode != 0, wrong_ref.stdout
    profile_args = [a if a != PROFILE else "zz" for a in base]
    wrong_profile = run_producer(*profile_args)
    assert wrong_profile.returncode != 0, wrong_profile.stdout
    attempt_args = [a if a != "2" else "0" for a in base]
    wrong_attempt = run_producer(*attempt_args)
    assert wrong_attempt.returncode != 0, wrong_attempt.stdout


def _assembled(directory):
    payloads = directory / "payloads"
    payloads.mkdir(parents=True)
    _payloads(payloads, _good_host(), _good_quickstart(), _good_board())
    envelope = run_producer(
        "envelope", "--dir", str(payloads), "--commit", COMMIT,
        "--run-id", "57", "--attempt", "2", "--profile", PROFILE,
        "--ref", REF, "--required-ref", REF,
        "--out", str(payloads / "qualification.json"))
    assert envelope.returncode == 0, envelope.stderr
    return payloads


def _verify(payloads, commit=COMMIT, profile=PROFILE):
    return run_producer(
        "verify", "--dir", str(payloads), "--commit", commit,
        "--run-id", "57", "--attempt", "2", "--artifact-id", "99",
        "--profile", profile)


def test_verify_accepts_producer_built_set(tmp_path):
    payloads = _assembled(tmp_path)
    result = _verify(payloads)
    assert result.returncode == 0, result.stderr


def _reenvelope(payloads):
    rebuilt = run_producer(
        "envelope", "--dir", str(payloads), "--commit", COMMIT,
        "--run-id", "57", "--attempt", "2", "--profile", PROFILE,
        "--ref", REF, "--required-ref", REF,
        "--out", str(payloads / "qualification.json"))
    assert rebuilt.returncode == 0, rebuilt.stderr


def _mutated_board(payloads, mutate):
    board = json.loads((payloads / "matrix-report.json").read_text())
    mutate(board)
    (payloads / "matrix-report.json").write_text(json.dumps(board))
    _reenvelope(payloads)
    return _verify(payloads)


def test_verify_refuses_short_or_duplicate_board(tmp_path):
    payloads = _assembled(tmp_path)
    short = _mutated_board(
        payloads, lambda board: board.update(results=board["results"][:139]))
    assert short.returncode != 0, short.stdout
    payloads = _assembled(tmp_path / "dup")

    def duplicate(board):
        board["results"][0] = dict(board["results"][1])

    assert _mutated_board(payloads, duplicate).returncode != 0


def test_verify_refuses_failed_or_skipped_cells(tmp_path):
    payloads = _assembled(tmp_path)

    def fail_cell(board):
        board["results"][0]["verdict"] = "fail"

    assert _mutated_board(payloads, fail_cell).returncode != 0
    payloads = _assembled(tmp_path / "skipped")

    def skip_cell(board):
        board["results"][0]["verdict"] = "skipped"

    assert _mutated_board(payloads, skip_cell).returncode != 0
    payloads = _assembled(tmp_path / "empty")
    assert _mutated_board(payloads, lambda board: board.update(results=[])).returncode != 0


def test_verify_refuses_tampered_or_mismatched_set(tmp_path):
    payloads = _assembled(tmp_path)
    with open(payloads / "host.json", "ab") as handle:
        handle.write(b" ")
    tampered = _verify(payloads)
    assert tampered.returncode != 0, tampered.stdout
    payloads = _assembled(tmp_path / "commit")
    wrong_commit = _verify(payloads, commit="0" * 40)
    assert wrong_commit.returncode != 0, wrong_commit.stdout
    payloads = _assembled(tmp_path / "quickstart")
    quickstart = json.loads((payloads / "guest-quickstart.json").read_text())
    quickstart["checks"]["kvm"]["packet_runs"][1]["value"] = 7
    (payloads / "guest-quickstart.json").write_text(json.dumps(quickstart))
    _reenvelope(payloads)
    bad_quickstart = _verify(payloads)
    assert bad_quickstart.returncode != 0, bad_quickstart.stdout
