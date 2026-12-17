# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Release qualification producer (offline-capable builders).

Assembles the flat release-qualification artifact from observed
producer outputs: hosted lock candidate handling, host lane parsing,
guest verify/packet legs, envelope binding and shared-consumer
verification. Every subcommand fails closed; simulations stay in
tests and are labeled there.
"""
import argparse
import difflib
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import release_attestation as consumer

HOST_LANES = ("unit", "compiler", "package", "smoke")
PAYLOADS = ("matrix-report.json", "host.json", "guest-quickstart.json")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
QUICKSTART_KERNEL = "6.12.0-061200-generic"


class Refusal(Exception):
    pass


def fail(message):
    raise Refusal(message)


def load_json(path, what):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        fail("%s is unreadable: %s" % (what, exc))


def write_json(path, value):
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
    except OSError as exc:
        fail("cannot write %s: %s" % (path, exc))


def digest_file(path):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError as exc:
        fail("cannot hash %s: %s" % (path, exc))
    return digest.hexdigest()


def find_debs(cache_root, release, filename):
    matches = sorted(
        str(path) for path in Path(cache_root, release).rglob("*")
        if path.is_file() and path.name == filename)
    if not matches:
        fail("lane cache is missing %s under %s" % (filename, release))
    if len(matches) > 1:
        fail("lane cache holds %d copies of %s; refusing to pick"
             % (len(matches), filename))
    return matches[0]


def cmd_lanes_doc(args):
    lock = load_json(args.lock, "kernels lock")
    lanes = lock.get("lanes")
    if not isinstance(lanes, list) or not lanes:
        fail("kernels lock names no lanes")
    document = {"lanes": []}
    for lane in lanes:
        if not isinstance(lane, dict):
            fail("kernels lock lane is not an object")
        for key in ("id", "release", "kernel_release", "accelerator",
                    "vng_argv_prefix", "kernel_debs"):
            if key not in lane:
                fail("lane %r lacks %r" % (lane.get("id"), key))
        debs = []
        for deb in lane["kernel_debs"]:
            if not isinstance(deb, dict) or not deb.get("file") or not deb.get("sha256"):
                fail("lane %r carries a deb without file+sha256" % lane["id"])
            found = find_debs(args.cache_root, lane["release"], deb["file"])
            if digest_file(found) != deb["sha256"]:
                fail("cache hash mismatch for %s" % deb["file"])
            debs.append(found)
        document["lanes"].append({
            "id": lane["id"],
            "release": lane["release"],
            "kernel_release": lane["kernel_release"],
            "accelerator": lane["accelerator"],
            "vng_argv_prefix": list(lane["vng_argv_prefix"]),
            "debs": debs,
        })
    write_json(args.out, document)
    return 0


REVIEW_METADATA = ("status", "generated_by", "notes")


def cmd_lock_compare(args):
    candidate = load_json(args.candidate, "candidate lock")
    if not os.path.isfile(args.committed):
        fail("hosted lock absent: review the candidate artifact and commit "
             "ci/kernels.hosted.lock.json before real qualification")
    committed = load_json(args.committed, "committed hosted lock")
    if not isinstance(candidate, dict) or not isinstance(committed, dict):
        fail("lock documents must be objects")
    differences = []
    for key in sorted(set(candidate) | set(committed)):
        if key in REVIEW_METADATA:
            continue
        if candidate.get(key) != committed.get(key):
            differences.append(key)
    if differences:
        detail = []
        for key in differences:
            wanted = json.dumps(committed.get(key), sort_keys=True)
            got = json.dumps(candidate.get(key), sort_keys=True)
            detail.extend(difflib.unified_diff(
                [wanted], [got], "committed:" + key, "candidate:" + key))
        sys.stderr.write("hosted lock drift in %s:\n%s\n"
                         % (", ".join(differences), "\n".join(detail[:40])))
        return 1
    return 0


def cmd_lock_candidate(args):
    venv = Path(args.venv)
    vng = venv / "bin" / "vng"
    virtme_run = venv / "bin" / "virtme-run"
    venv_python = venv / "bin" / "python"
    for path in (vng, virtme_run, venv_python):
        if not (path.is_file() and os.access(path, os.X_OK)):
            fail("venv entry is missing or not executable: %s" % path)
    try:
        module_root = subprocess.run(
            [str(venv_python), "-c",
             "import site; print(site.getsitepackages()[0])"],
            capture_output=True, text=True, timeout=60)
    except OSError as exc:
        fail("cannot query the venv site-packages: %s" % exc)
    if module_root.returncode != 0:
        fail("cannot query the venv site-packages: %s" % module_root.stderr.strip())
    work = tempfile.mkdtemp(prefix="hosted-lanes-")
    lanes_doc = os.path.join(work, "lanes.json")
    inner = argparse.Namespace(lock=args.lock, cache_root=args.cache_root, out=lanes_doc)
    try:
        if cmd_lanes_doc(inner) != 0:
            fail("cannot build the lanes document")
    except Refusal as exc:
        fail("cannot build the lanes document: %s" % exc)
    refresh = args.lock_refresh
    command = [sys.executable, refresh] if refresh.endswith(".py") else [refresh]
    command += [
        "generate", "--kind", "kernels",
        "--vng", str(vng), "--virtme-run", str(virtme_run),
        "--qemu", args.qemu, "--qemu-binary", args.qemu_binary,
        "--module-root", module_root.stdout.strip(),
        "--first-party", "virtme_ng,virtme",
        "--runner-kind", "pip-venv", "--emulator-kind", "debian-package",
        "--lanes", lanes_doc, "--out", args.out, "--report", args.report,
    ]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=600)
    except OSError as exc:
        fail("cannot run the lock generator: %s" % exc)
    sys.stderr.write(proc.stderr)
    if proc.returncode != 0:
        fail("lock generator exited %d" % proc.returncode)
    return 0


def parse_task_log(path, lane):
    try:
        with open(path, encoding="utf-8") as handle:
            lines = [line.strip() for line in handle if line.strip()]
    except OSError:
        fail("host lane %s produced no log" % lane)
    for line in reversed(lines):
        try:
            summary = json.loads(line)
        except ValueError:
            continue
        if isinstance(summary, dict) and summary.get("lane") == lane:
            return summary
    fail("host lane %s log carries no lane summary" % lane)


def cmd_host_json(args):
    if not HEX64.match(args.profile):
        fail("profile digest is not 64 hex characters")
    lanes = {}
    for lane in HOST_LANES:
        summary = parse_task_log(os.path.join(args.tasks, lane + ".log"), lane)
        modules = summary.get("modules")
        passed = summary.get("passed")
        if (not isinstance(modules, int) or modules <= 0
                or not isinstance(passed, int) or passed <= 0 or passed > modules):
            fail("host lane %s reports no passes" % lane)
        if summary.get("exit") != 0 or "failed_modules" in summary:
            fail("host lane %s failed" % lane)
        lanes[lane] = {"task": "test-%s" % lane, "exit_code": 0,
                       "passed": passed, "failed": 0, "skipped": 0}
    write_json(args.out, {
        "schema": "mojobpf-host-qualification/v1",
        "commit": args.commit,
        "profile_sha256": args.profile,
        "runner_environment": "github-hosted",
        "lanes": lanes,
    })
    return 0


def cmd_run_verify(args):
    if args.accelerator not in ("tcg", "kvm"):
        fail("verify accelerator must be tcg or kvm")
    with tempfile.TemporaryDirectory(prefix="verify-leg-") as work:
        result_path = os.path.join(work, "result.json")
        command = [args.mojobpf, "verify", "--kernel",
                   "--object", args.object, "--release", args.release,
                   "--accelerator", args.accelerator,
                   "--kernels-lock", args.lock, "--vng", args.vng,
                   "--json", "--output", result_path]
        try:
            proc = subprocess.run(command, capture_output=True, text=True,
                                  timeout=args.timeout)
        except OSError as exc:
            fail("cannot run mojobpf verify: %s" % exc)
        if proc.returncode != 0:
            fail("mojobpf verify exited %d: %s"
                 % (proc.returncode, (proc.stderr or proc.stdout).strip()[-500:]))
        result = load_json(result_path, "verify result")
    runner = result.get("runner") if isinstance(result, dict) else None
    guest = result.get("guest") if isinstance(result, dict) else None
    load = result.get("load") if isinstance(result, dict) else None
    unload = result.get("unload") if isinstance(result, dict) else None
    cleanup = result.get("cleanup") if isinstance(result, dict) else None
    child = result.get("child") if isinstance(result, dict) else None
    for name, block in (("runner", runner), ("guest", guest), ("load", load),
                        ("unload", unload), ("cleanup", cleanup), ("child", child)):
        if not isinstance(block, dict):
            fail("verify result lacks %s" % name)
    kernel = guest.get("kernel")
    if (runner.get("accelerator") != args.accelerator
            or child.get("exit") != 0 or child.get("timed_out") is not False):
        fail("verify leg failed or ran under the wrong accelerator")
    if kernel != QUICKSTART_KERNEL or guest.get("kernel_expected") != QUICKSTART_KERNEL:
        fail("verify leg observed kernel %r, expected %r" % (kernel, QUICKSTART_KERNEL))
    if load.get("attempted") is not True or load.get("exit") != 0:
        fail("verify leg did not load successfully")
    if (unload.get("attempted") is not True or unload.get("ok") is not True
            or unload.get("pin_absent") is not True):
        fail("verify leg did not unload cleanly")
    if (cleanup.get("staging_removed") is not True or cleanup.get("kept") is not False
            or cleanup.get("error") is not None):
        fail("verify leg left staging behind")
    write_json(args.out, {
        "observed_accelerator": args.accelerator,
        "exit_code": 0,
        "kernel_verified": True,
        "kernel_release": kernel,
        "load_verified": True,
        "unload_verified": True,
        "cleanup_verified": True,
    })
    return 0


def lane_prefix(lock_path, lane_id):
    lock = load_json(lock_path, "kernels lock")
    lanes = lock.get("lanes")
    if not isinstance(lanes, list):
        fail("kernels lock names no lanes")
    for lane in lanes:
        if isinstance(lane, dict) and lane.get("id") == lane_id:
            if lane.get("accelerator") != "kvm":
                fail("packet runs require a kvm lane, not %s" % lane_id)
            prefix = lane.get("vng_argv_prefix")
            if not isinstance(prefix, list) or not prefix or not all(
                    isinstance(item, str) and item for item in prefix):
                fail("lane %s carries no vng argv prefix" % lane_id)
            return [item for item in prefix]
    fail("kernels lock names no lane %s" % lane_id)


def parse_map_dump(text, filename="<dump>"):
    try:
        entries = json.loads(text)
    except ValueError as exc:
        fail("map dump is not JSON: %s" % exc)
    if not isinstance(entries, list) or len(entries) != 1:
        fail("map dump holds %d entries, expected exactly one array cell"
             % (len(entries) if isinstance(entries, list) else -1))
    entry = entries[0]
    if not isinstance(entry, dict):
        fail("map dump entry is not an object")
    key, value = entry.get("key"), entry.get("value")
    if (not isinstance(key, list) or not key
            or any(not re.fullmatch(r"0x[0-9a-fA-F]{2}", item) or int(item, 16) != 0
                   for item in key)):
        fail("map dump key is not array index zero")
    if (not isinstance(value, list) or len(value) != 8
            or any(not re.fullmatch(r"0x[0-9a-fA-F]{2}", item) for item in value)):
        fail("map dump value is not eight raw bytes")
    return int.from_bytes(bytes(int(item, 16) for item in value), "little")


def cmd_run_packets(args):
    try:
        repeats = [int(item) for item in args.repeats.split(",")]
    except ValueError:
        fail("repeats must be comma-separated integers")
    if len(repeats) != 2 or any(item <= 0 for item in repeats):
        fail("packet runs need exactly two positive repeat counts")
    if not args.map:
        fail("packet runs name no map")
    prefix = lane_prefix(args.lock, args.lane)
    command = prefix + ["--user", "root", "--rwdir", args.qsdir, "--exec",
                        "bash %s %s %s %s %s %d %d"
                        % (shlex.quote(args.script), shlex.quote(args.qsdir),
                           shlex.quote(args.object), shlex.quote(args.pin),
                           shlex.quote(args.map), repeats[0], repeats[1])]
    command[0] = args.vng
    try:
        proc = subprocess.run(command, capture_output=True, text=True,
                              timeout=args.timeout)
    except OSError as exc:
        fail("cannot run the packet guest: %s" % exc)
    if proc.returncode != 0:
        fail("packet guest exited %d: %s"
             % (proc.returncode, (proc.stderr or proc.stdout).strip()[-500:]))
    output = proc.stdout
    cpu = None
    for line in output.splitlines():
        if "model name" in line and ":" in line:
            cpu = line.split(":", 1)[1].strip()
    if not cpu:
        fail("packet guest reported no cpu model")
    if "qemu" in cpu.lower():
        fail("packet guest runs on %r, not KVM" % cpu)
    dumps, returns = [], []
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Return value:"):
            match = re.match(r"Return value:\s*(-?\d+)", stripped)
            if not match:
                fail("packet guest return line is malformed: %r" % stripped[:80])
            returns.append(int(match.group(1)))
        elif stripped.startswith("["):
            dumps.append(stripped)
    if len(returns) != 2 or any(item != 2 for item in returns):
        fail("packet runs did not return XDP_PASS twice: %r" % (returns,))
    if len(dumps) != 2:
        fail("packet guest produced %d map dumps, expected two" % len(dumps))
    values = [parse_map_dump(dump) for dump in dumps]
    write_json(args.out, {
        "repeats": repeats,
        "map": args.map,
        "values": values,
        "cpu": cpu,
        "returns": returns,
    })
    return 0


def strict_leg(path, mode):
    leg = load_json(path, "%s leg" % mode)
    if not isinstance(leg, dict):
        fail("%s leg is not an object" % mode)
    expected = {
        "observed_accelerator": mode,
        "exit_code": 0,
        "kernel_verified": True,
        "kernel_release": QUICKSTART_KERNEL,
        "load_verified": True,
        "unload_verified": True,
        "cleanup_verified": True,
    }
    for key, value in expected.items():
        if leg.get(key) != value or isinstance(leg.get(key), bool) != isinstance(value, bool):
            fail("%s leg field %r is not %r" % (mode, key, value))
    return {key: leg[key] for key in expected}


def cmd_quickstart_json(args):
    if not HEX64.match(args.profile):
        fail("profile digest is not 64 hex characters")
    tcg = strict_leg(args.tcg, "tcg")
    kvm = strict_leg(args.kvm, "kvm")
    packets = load_json(args.packets, "packet evidence")
    if not isinstance(packets, dict):
        fail("packet evidence is not an object")
    repeats, values = packets.get("repeats"), packets.get("values")
    if repeats != [3, 5] or values != [3, 8]:
        fail("packet evidence is not the 3 then 8 readings")
    runs = [
        {"repeat": repeat, "map": packets.get("map"), "value": value}
        for repeat, value in zip(repeats, values)
    ]
    if not isinstance(packets.get("map"), str) or not packets["map"]:
        fail("packet evidence names no map")
    if sum(repeats) != values[-1]:
        fail("packet readings do not match the executed total")
    kvm = dict(kvm)
    kvm["packets_observed"] = values[-1]
    kvm["packet_runs"] = runs
    write_json(args.out, {
        "schema": "mojobpf-guest-quickstart/v1",
        "commit": args.commit,
        "profile_sha256": args.profile,
        "runner_environment": "github-hosted",
        "checks": {"tcg": tcg, "kvm": kvm},
    })
    return 0


def cmd_envelope(args):
    if not HEX64.match(args.profile):
        fail("profile digest is not 64 hex characters")
    if args.ref != args.required_ref:
        fail("refusing to bind %r, required %r" % (args.ref, args.required_ref))
    try:
        run_id, attempt = int(args.run_id), int(args.attempt)
    except ValueError:
        fail("run id and attempt must be integers")
    if run_id <= 0 or attempt <= 0:
        fail("run id and attempt must be positive")
    try:
        names = sorted(name for name in os.listdir(args.dir)
                       if name != "qualification.json")
    except OSError as exc:
        fail("cannot list payloads: %s" % exc)
    if names != sorted(PAYLOADS):
        fail("payload set is %r, expected exactly %r" % (names, sorted(PAYLOADS)))
    files = {}
    for name in PAYLOADS:
        files[name] = digest_file(os.path.join(args.dir, name))
    write_json(args.out, {
        "schema": "mojobpf-release-qualification/v1",
        "commit": args.commit,
        "run_id": run_id,
        "run_attempt": attempt,
        "profile_sha256": args.profile,
        "protected_ref": True,
        "files": files,
    })
    return 0


def cmd_verify(args):
    directory = Path(args.dir)
    try:
        run_id, attempt, artifact_id = (int(args.run_id), int(args.attempt),
                                        int(args.artifact_id))
    except ValueError:
        fail("run id, attempt and artifact id must be integers")
    if run_id <= 0 or attempt <= 0 or artifact_id <= 0:
        fail("run id, attempt and artifact id must be positive")
    try:
        consumer.qualification_files(
            directory, (run_id, attempt, artifact_id, args.commit, args.profile),
            args.commit)
    except ValueError as exc:
        fail("qualification set refused: %s" % exc)
    print("qualification set verified: 140 cells plus host and quickstart receipts")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    lanes = sub.add_parser("lanes-doc")
    lanes.add_argument("--lock", required=True)
    lanes.add_argument("--cache-root", required=True)
    lanes.add_argument("--out", required=True)

    compare = sub.add_parser("lock-compare")
    compare.add_argument("--candidate", required=True)
    compare.add_argument("--committed", required=True)

    candidate = sub.add_parser("lock-candidate")
    candidate.add_argument("--lock-refresh", required=True)
    candidate.add_argument("--venv", required=True)
    candidate.add_argument("--qemu", required=True)
    candidate.add_argument("--qemu-binary", required=True)
    candidate.add_argument("--lock", required=True)
    candidate.add_argument("--cache-root", required=True)
    candidate.add_argument("--out", required=True)
    candidate.add_argument("--report", required=True)

    host = sub.add_parser("host-json")
    host.add_argument("--tasks", required=True)
    host.add_argument("--profile", required=True)
    host.add_argument("--commit", required=True)
    host.add_argument("--out", required=True)

    verify_leg = sub.add_parser("run-verify")
    verify_leg.add_argument("--mojobpf", required=True)
    verify_leg.add_argument("--object", required=True)
    verify_leg.add_argument("--release", required=True)
    verify_leg.add_argument("--accelerator", required=True)
    verify_leg.add_argument("--lock", required=True)
    verify_leg.add_argument("--vng", required=True)
    verify_leg.add_argument("--out", required=True)
    verify_leg.add_argument("--timeout", type=int, default=1200)

    packets = sub.add_parser("run-packets")
    packets.add_argument("--vng", required=True)
    packets.add_argument("--lock", required=True)
    packets.add_argument("--lane", required=True)
    packets.add_argument("--script", required=True)
    packets.add_argument("--qsdir", required=True)
    packets.add_argument("--object", required=True)
    packets.add_argument("--pin", required=True)
    packets.add_argument("--map", required=True)
    packets.add_argument("--repeats", required=True)
    packets.add_argument("--out", required=True)
    packets.add_argument("--timeout", type=int, default=1200)

    quickstart = sub.add_parser("quickstart-json")
    quickstart.add_argument("--tcg", required=True)
    quickstart.add_argument("--kvm", required=True)
    quickstart.add_argument("--packets", required=True)
    quickstart.add_argument("--profile", required=True)
    quickstart.add_argument("--commit", required=True)
    quickstart.add_argument("--out", required=True)

    envelope = sub.add_parser("envelope")
    envelope.add_argument("--dir", required=True)
    envelope.add_argument("--commit", required=True)
    envelope.add_argument("--run-id", required=True)
    envelope.add_argument("--attempt", required=True)
    envelope.add_argument("--profile", required=True)
    envelope.add_argument("--ref", required=True)
    envelope.add_argument("--required-ref", required=True)
    envelope.add_argument("--out", required=True)

    verify = sub.add_parser("verify")
    verify.add_argument("--dir", required=True)
    verify.add_argument("--commit", required=True)
    verify.add_argument("--run-id", required=True)
    verify.add_argument("--attempt", required=True)
    verify.add_argument("--artifact-id", required=True)
    verify.add_argument("--profile", required=True)
    return parser


COMMANDS = {
    "lanes-doc": cmd_lanes_doc,
    "lock-compare": cmd_lock_compare,
    "lock-candidate": cmd_lock_candidate,
    "host-json": cmd_host_json,
    "run-verify": cmd_run_verify,
    "run-packets": cmd_run_packets,
    "quickstart-json": cmd_quickstart_json,
    "envelope": cmd_envelope,
    "verify": cmd_verify,
}


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except Refusal as exc:
        sys.stderr.write("qualification producer refused: %s\n" % exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
