# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Helper availability and GPL-only restriction proofs.

The helper capability registry records the twelve profile helpers
as available and non-GPL plus one GPL-only witness (helper 35,
``bpf_get_current_task``) admitted by no profile. This suite
proves the restriction end to end:

* gate agreement (host): the independent C witness object fails
  the pre-publication gate with exactly the helper-license
  preflight diagnostic (``MBPF709``) plus the declaration-pair
  GPL refusal (``MBPF704``), while the qualified Mojo counter
  object passes the same gate cleanly;
* declaration discipline (host): the preflight quotes the
  declaration unchanged and its remedy restricts the program
  instead of suggesting a declaration change; the witness keeps
  the project's non-GPL license bytes, and no code path rewrites
  them to gain helper access;
* kernel rejection (disposable guest): the witness load fails,
  classifies as ``verifier`` (never loader or environment), and
  carries the kernel's GPL-restriction marker, with the full raw
  log preserved; the no-call control (same shape, no helper call)
  loads and unloads cleanly on the same lane, attributing the
  rejection to the helper call; no residue remains.

The GPL-declared positive (the same call admitted under a
GPL-compatible declaration) is deliberately out of scope:
ordinary event support never depends on it.

Requires ``mojo``, ``llc``, ``clang``, ``bpftool`` and ``vng`` on
PATH plus the pinned kernels. ``MOJOBPF_VNG_RELEASE`` selects the
guest lane (default ``v6.12``). A missing tool or lane is an
environment failure; a failing proof step is a proof failure.
Neither ever passes.

Runnable directly (``python3
tests/verifier/test_helper_licenses.py``) or under any
``test_``-style runner. Standard library only.
"""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
sys.path.insert(
    0, os.path.join(REPO_ROOT, "tests", "harness")
)
import lane_lock  # noqa: E402
import guest_proc  # noqa: E402
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

from mojobpf.build import FRONTEND_TARGET_FLAGS  # noqa: E402

WITNESS_SOURCE = os.path.join(
    REPO_ROOT, "tests", "reference_c", "gpl_witness.bpf.c"
)
WITNESS_SOURCE_REL = os.path.join(
    "tests", "reference_c", "gpl_witness.bpf.c"
)
NOCALL_SOURCE = os.path.join(
    REPO_ROOT, "tests", "reference_c", "gpl_witness_nocall.bpf.c"
)
NOCALL_SOURCE_REL = os.path.join(
    "tests", "reference_c", "gpl_witness_nocall.bpf.c"
)
COUNTER_SOURCE = os.path.join(
    REPO_ROOT, "examples", "tracepoint_counter", "counter.mojo"
)
SDK_INCLUDE = os.path.join(REPO_ROOT, "src", "mojobpf", "resources", "sdk")
ADAPTER = os.path.join(
    REPO_ROOT, "src", "mojobpf", "resources", "adapter", "mojo_ir_adapter.py"
)
LOCKFILE = os.path.join(REPO_ROOT, "toolchains.lock.json")

sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

from mojobpf import helpers as helpers_module  # noqa: E402
from mojobpf import inspect as inspect_module  # noqa: E402
from mojobpf.verify import (  # noqa: E402
    classify_load_output,
    read_elf_sections,
)

# The guest must test exactly the qualified bytes.
WITNESS_OBJECT_HASH = (
    "c777f457c043ee7581000b29cc35023120712a9dc7722297054b89aa9c4acd2d"
)
NOCALL_OBJECT_HASH = (
    "cee6f700492dad8e978cc2c4c98fa2d4dc09d74aed6405da5a0c58d38100b60e"
)
COUNTER_OBJECT_HASH = (
    "b687af78c3056e2299929cd635044875f8369f9ca6e27f626c4f55c4def8b67a"
)

APACHE = "Apache-2.0 WITH LLVM-exception"
PROFILE = "linux-bpfel-v3"

# The kernel's GPL-restriction class marker (observed in the
# verifier log; the full raw log is preserved alongside).
GPL_MARKER = "GPL-restricted function"

GUEST_TIMEOUT = 900


class EnvironmentFailure(Exception):
    """The toolchain or lane needed by this test is missing."""


class ProofFailure(Exception):
    """A proof step failed inside the guest."""


def run_step(argv, timeout=600, cwd=None):
    return subprocess.run(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        cwd=cwd,
    )


def run_guest(argv, stage, timeout):
    """Run one owned child as a session leader with tree cleanup.

    Thin mapping over the shared owned runner
    (tests/harness/guest_proc.py): on timeout the whole owned
    tree (the booted guest included) is killed and reaped and an
    :class:`EnvironmentFailure` surfaces with the partial
    output; an interruption reaps the owned tree and propagates.
    Returns ``(returncode, output)``. The transcript is saved
    under ``stage``.
    """
    try:
        return guest_proc.run_owned(argv, stage, timeout)
    except guest_proc.GuestTimeout as exc:
        raise EnvironmentFailure(
            "guest run timed out after %ds; owned tree killed "
            "and reaped; partial output (last 2000 chars): %r"
            % (timeout, exc.output[-2000:])
        )


def check_tools(*tools):
    for tool in tools:
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)


def vng_release():
    release = os.environ.get("MOJOBPF_VNG_RELEASE", "v6.12")
    if not re.fullmatch(r"v\d+\.\d+(\.\d+)?(-rc\d+)?", release):
        raise EnvironmentFailure(
            "MOJOBPF_VNG_RELEASE must look like v6.12, got %r" % release
        )
    return release


def sha256_file(path):
    with guest_proc.open_consumed(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def clang_version():
    proc = run_step(["clang", "--version"])
    if proc.returncode != 0:
        raise EnvironmentFailure(
            "clang --version failed (exit %d)" % proc.returncode
        )
    first = (proc.stdout or "").splitlines()
    if not first:
        raise EnvironmentFailure("clang --version printed nothing")
    return first[0].strip()


def build_control(source_rel, workdir, tag, want_hash):
    """Build one C fixture; assert the qualified object bytes.

    The fixture objects carry DWARF, so the build maps the debug
    compilation directory to a fixed placeholder: identical sources
    produce byte-identical objects from any checkout directory. A
    clang version mismatch is an environment failure, never a proof
    failure.
    """
    with open(LOCKFILE, encoding="utf-8") as handle:
        lock = json.load(handle)
    want_version = lock["tools"]["clang"]["version"]
    observed_version = clang_version()
    if observed_version != want_version:
        raise EnvironmentFailure(
            "clang version %r does not match the pinned %r"
            % (observed_version, want_version)
        )
    build_root = os.path.realpath(REPO_ROOT)
    object_path = os.path.join(workdir, "%s.bpf.o" % tag)
    proc = guest_proc.compile_consumed(run_step,
        [
            "clang", "--target=bpf", "-O2", "-g", "-c",
            "-fdebug-prefix-map=%s=." % build_root,
            source_rel, "-o", object_path,
        ],
        source=source_rel, cwd=build_root,
    )
    if proc.returncode != 0 or proc.stderr != "":
        raise ProofFailure(
            "control build failed for %s: exit=%d stderr=%r"
            % (source_rel, proc.returncode, proc.stderr[-2000:])
        )
    observed = sha256_file(object_path)
    if observed != want_hash:
        raise ProofFailure(
            "staged %s bytes %s do not match the qualified %s"
            % (tag, observed, want_hash)
        )
    return object_path


def build_counter(workdir):
    """Build the Mojo counter; assert the qualified object bytes."""
    raw_path = os.path.join(workdir, "counter.ll")
    adapted_path = os.path.join(workdir, "counter.bpf.ll")
    object_path = os.path.join(workdir, "counter.bpf.o")
    proc = guest_proc.compile_consumed(run_step,
        [
            "mojo", "build", "--emit", "llvm", *FRONTEND_TARGET_FLAGS,
            "-I", SDK_INCLUDE, "-o", raw_path, COUNTER_SOURCE,
        ], source=COUNTER_SOURCE,
    )
    if proc.returncode != 0 or proc.stderr != "":
        raise ProofFailure(
            "frontend failed for %s: exit=%d stderr=%r"
            % (COUNTER_SOURCE, proc.returncode, proc.stderr[-1000:])
        )
    proc = run_step(
        [
            sys.executable, ADAPTER,
            "--input", raw_path, "--output", adapted_path,
        ]
    )
    if proc.returncode != 0:
        raise ProofFailure(
            "adapter failed for %s: %s%s"
            % (COUNTER_SOURCE, proc.stdout[-500:], proc.stderr[-500:])
        )
    proc = run_step(
        [
            "llc", "-mtriple=bpfel", "-mcpu=v3", "-filetype=obj",
            adapted_path, "-o", object_path,
        ]
    )
    if proc.returncode != 0 or proc.stderr != "":
        raise ProofFailure(
            "backend failed for %s: exit=%d stderr=%r"
            % (COUNTER_SOURCE, proc.returncode, proc.stderr[-1000:])
        )
    observed = sha256_file(object_path)
    if observed != COUNTER_OBJECT_HASH:
        raise ProofFailure(
            "staged counter bytes %s do not match the qualified %s"
            % (observed, COUNTER_OBJECT_HASH)
        )
    return object_path


_FIXTURE = {}


def fixture():
    """Build the three objects once per process; return their paths."""
    if "witness" in _FIXTURE:
        return _FIXTURE
    check_tools("mojo", "llc", "clang", "bpftool", "vng")
    for path in (WITNESS_SOURCE, NOCALL_SOURCE, COUNTER_SOURCE):
        if not os.path.isfile(path):
            raise EnvironmentFailure("missing repo file: %s" % path)
    workdir = guest_proc.owned_stage(prefix="mojo-helper-licenses-")
    witness = build_control(
        WITNESS_SOURCE_REL, workdir, "witness", WITNESS_OBJECT_HASH
    )
    nocall = build_control(
        NOCALL_SOURCE_REL, workdir, "nocall", NOCALL_OBJECT_HASH
    )
    counter = build_counter(workdir)
    _FIXTURE.update(
        {"witness": witness, "nocall": nocall, "counter": counter}
    )
    return _FIXTURE


def license_bytes_of(object_path):
    _names, payload = read_elf_sections(object_path)
    if payload is None:
        raise ProofFailure(
            "object %s carries no license section" % object_path
        )
    return payload


GUEST_SCRIPT = r"""#!/bin/bash
# Helper-license guest proof. Loads the no-call control (expect
# success, then unload) and the GPL-only witness (expect a
# verifier rejection carrying the kernel's GPL-restriction
# marker), then proves no residue remains.
set -u
export PYTHONDONTWRITEBYTECODE=1
STAGE="__STAGE__"
cd "$STAGE"
for i in 1 2 3 4 5 6; do echo "padding-$i: virtme-exec-drops-leading-bytes-0123456789abcdef"; done
echo "=== begin helper-licenses ==="
echo "guest-kernel: $(uname -r)"
bpftool version | head -1
echo "--- staged hashes ---"
sha256sum guest_helper_licenses.sh witness.bpf.o nocall.bpf.o
echo "__WITNESS_HASH__  witness.bpf.o" | sha256sum -c - || { echo "STAGE-HASH-MISMATCH witness"; exit 1; }
echo "__NOCALL_HASH__  nocall.bpf.o" | sha256sum -c - || { echo "STAGE-HASH-MISMATCH nocall"; exit 1; }
echo "staged bytes: qualified"
echo "--- pins before ---"
map_show_filtered() {
  # bpftool 7.6 observes its own ephemeral iterator maps
  # (pid_iter.*) with per-run IDs and PIDs, and leaks its
  # skeleton maps (libbpf_global, libbpf_det_bind), so raw
  # `map show` output never compares equal across runs.
  # Drop exactly those tool-owned entries and the ephemeral
  # pids lines; suite maps (mojobpf_map*) always pass
  # through, so a real stray still fails the comparison.
  bpftool map show | awk '
    /^[0-9]+:/ { skip = ($0 ~ /name (pid_iter\.[A-Za-z0-9_.]*|libbpf_global|libbpf_det_bind)( |$)/) }
    skip { next }
    /^[[:space:]]+pids / { next }
    { print }'
  return ${PIPESTATUS[0]}
}
PINS_BEFORE=$(ls /sys/fs/bpf/)
LINKS_BEFORE=$(bpftool link show)
PROGS_BEFORE=$(bpftool prog show)
MAPS_BEFORE=$(map_show_filtered)
echo "$PINS_BEFORE"
echo "$LINKS_BEFORE"
echo "--- tracepoint probe ---"
bpftool feature probe kernel > feature.txt 2>&1
TP_LINE=$(grep "program_type tracepoint is" feature.txt | head -1 || true)
echo "tracepoint-probe: $TP_LINE"
echo "--- no-call control ---"
bpftool prog load nocall.bpf.o /sys/fs/bpf/lic_nocall type tracepoint >/tmp/lic-nocall.log 2>&1
NOCALL_EXIT=$?
echo "nocall-load-exit: $NOCALL_EXIT"
cat /tmp/lic-nocall.log
if [ "$NOCALL_EXIT" != "0" ]; then
  echo "CONTROL-LOAD-FAILED: this lane cannot load tracepoint programs"
  exit 3
fi
rm -f /sys/fs/bpf/lic_nocall
echo "control: loaded+unloaded"
echo "--- witness load ---"
bpftool prog load witness.bpf.o /sys/fs/bpf/lic_witness type tracepoint >/tmp/lic-witness.log 2>&1
WITNESS_EXIT=$?
echo "witness-load-exit: $WITNESS_EXIT"
echo "=== BEGIN witness-log ==="
cat /tmp/lic-witness.log
echo "=== END witness-log ==="
[ "$WITNESS_EXIT" != "0" ] || { echo "WITNESS-UNEXPECTEDLY-LOADED"; exit 1; }
grep -q "GPL-restricted function" /tmp/lic-witness.log || { echo "GPL-MARKER-MISSING"; exit 1; }
echo "witness: rejected with the GPL marker"
rm -f /sys/fs/bpf/lic_witness
echo "--- stray check ---"
for _ in $(seq 1 600); do
  PINS_AFTER=$(ls /sys/fs/bpf/)
  LINKS_AFTER=$(bpftool link show)
  PROGS_AFTER=$(bpftool prog show)
  MAPS_AFTER=$(map_show_filtered)
  [ "$PINS_AFTER" = "$PINS_BEFORE" ] && [ "$LINKS_AFTER" = "$LINKS_BEFORE" ] && [ "$PROGS_AFTER" = "$PROGS_BEFORE" ] && [ "$MAPS_AFTER" = "$MAPS_BEFORE" ] && break
  sleep 0.1
done
echo "$PINS_AFTER"
echo "$LINKS_AFTER"
[ "$PINS_AFTER" = "$PINS_BEFORE" ] || { echo "STRAY-PINS"; exit 1; }
[ "$LINKS_AFTER" = "$LINKS_BEFORE" ] || { echo "STRAY-LINKS"; exit 1; }
[ "$PROGS_AFTER" = "$PROGS_BEFORE" ] || { echo "STRAY-PROGS"; exit 1; }
[ "$MAPS_AFTER" = "$MAPS_BEFORE" ] || { echo "STRAY-MAPS"; exit 1; }
echo "cleanup: proven"
echo "=== end helper-licenses ==="
"""

_RESULT = None
_STAGE = None
_ATTEMPT_ERROR = None


def executed():
    """Boot one guest and run the license proof; cache the transcript.

    The attempt outcome is recorded: a failure raises the
    recorded error on later calls instead of rerunning the
    guest solely to recover finish evidence (the failed
    attempt's stage stays preserved in _STAGE).
    """
    global _ATTEMPT_ERROR
    if _RESULT is not None:
        return _RESULT
    if _ATTEMPT_ERROR is not None:
        raise _ATTEMPT_ERROR
    try:
        return _executed_once()
    except (
        EnvironmentFailure, guest_proc.HarnessEnvironment,
        ProofFailure, AssertionError, subprocess.TimeoutExpired,
        guest_proc.TargetLeaseRequired,
    ) as exc:
        _ATTEMPT_ERROR = exc
        raise


def _executed_once():
    """Run the single guest attempt; see executed()."""
    global _RESULT, _STAGE
    # Lease before builds: the guest path refuses here with
    # NOT_RUN before any compiler work, while host-side tests
    # keep calling fixture() directly without a lease.
    guest_proc.require_target_lease("helper_licenses")
    fix = fixture()
    release = vng_release()
    stage = guest_proc.owned_stage(prefix="mojo-helper-licenses-", dir="/tmp")
    # Preserve immediately: a failure below must still
    # finalize this stage, never stage_dir=None.
    _STAGE = stage
    staged_script = os.path.join(stage, "guest_helper_licenses.sh")
    script = (
        GUEST_SCRIPT.replace("__STAGE__", stage)
        .replace("__WITNESS_HASH__", WITNESS_OBJECT_HASH)
        .replace("__NOCALL_HASH__", NOCALL_OBJECT_HASH)
    )
    with open(staged_script, "w", encoding="utf-8") as handle:
        handle.write(script)
    for source, name in (
        (fix["witness"], "witness.bpf.o"),
        (fix["nocall"], "nocall.bpf.o"),
    ):
        guest_proc.copy_consumed(source, os.path.join(stage, name))
    os.chmod(stage, 0o755)
    os.chmod(staged_script, 0o644)
    os.chmod(os.path.join(stage, "witness.bpf.o"), 0o644)
    os.chmod(os.path.join(stage, "nocall.bpf.o"), 0o644)
    # A1 guest handoff: consume the staged bytes through the recorder
    # and re-stage from the consumed buffers, so the provenance case
    # compares guest-reported hashes against an attested identity.
    guest_proc.stage_consumed_for_guest(
        guest_proc.active_recorder(), stage,
        ("guest_helper_licenses.sh", "witness.bpf.o", "nocall.bpf.o"),
    )
    try:
        returncode, output = run_guest(
            ["vng", "--run", release, *guest_proc.vng_accelerator_argv(),
             "--exec", "bash %s" % staged_script],
            stage,
            GUEST_TIMEOUT,
        )
    except ProofFailure as exc:
        raise ProofFailure(
            "guest %s: %s; stage %s" % (release, exc, stage)
        )
    if "CONTROL-LOAD-FAILED:" in output:
        raise EnvironmentFailure(
            "guest %s cannot load tracepoint programs; "
            "stage %s" % (release, stage)
        )
    verdict = guest_proc.classify_guest_exit(
        returncode, output,
        records=(),
        progress_banner="=== begin helper-licenses ===",
        product_markers=(
            "WITNESS-UNEXPECTEDLY-LOADED",
            "GPL-MARKER-MISSING",
        ),
    )
    if verdict == "proof":
        raise ProofFailure(
            "guest %s failed with proof evidence (exit %d); "
            "stage %s\n%s"
            % (release, returncode, stage, output[-6000:])
        )
    if verdict == "env":
        raise EnvironmentFailure(
            "guest %s failed (exit %d); stage %s\n%s"
            % (release, returncode, stage, output[-6000:])
        )
    for marker in ("=== end helper-licenses ===", "cleanup: proven"):
        if marker not in output:
            raise guest_proc.GuestMissing(
                "guest %s transcript incomplete; stage %s\n%s"
                % (release, stage, output[-6000:])
            )
    try:
        kernel = lane_lock.booted_kernel_from_output(output)
        lane_lock.check_booted_kernel(kernel, REPO_ROOT, release)
    except lane_lock.LaneLockError as exc:
        raise ProofFailure(str(exc))
    _RESULT = output
    return _RESULT


def test_guest_provenance():
    output = executed()
    stage = _STAGE
    assert stage is not None, "guest stage must be preserved"
    rec = guest_proc.active_recorder()
    reported = guest_proc.parse_reported_hashes(output)
    for name in (
        "guest_helper_licenses.sh",
        "witness.bpf.o",
        "nocall.bpf.o",
    ):
        if rec is None:
            # No attestation context (standalone/pytest run):
            # fall back to the legacy post-hoc comparison.
            expected = sha256_file(os.path.join(stage, name))
            assert expected in output, (
                "guest must re-verify staged hash of %s" % name
            )
            continue
        expected = rec.consumed_staged_digest(name, stage)
        assert expected is not None, (
            "staged bytes missing for %s" % name
        )
        assert reported.get(name) == expected, (
            "guest must report the consumed bytes of %s" % name
        )
    print("PASS guest reported the consumed closure bytes")


def witness_log(output):
    """Extract the raw witness load log from the transcript."""
    match = re.search(
        r"=== BEGIN witness-log ===\n(.*?)\n=== END witness-log ===",
        output,
        re.DOTALL,
    )
    if match is None:
        raise ProofFailure("transcript has no witness-log block")
    return match.group(1)


def test_fixture_build_portable():
    """Control: the C fixtures build byte-identically anywhere.

    Host-only (no guest): rebuild both fixtures with the checkout
    root redirected to a temporary source copy and require the
    qualified hashes, so the pins can never depend on a private
    directory again.
    """
    global REPO_ROOT
    previous = REPO_ROOT
    replica = tempfile.mkdtemp(prefix="mojo-licenses-replica-")
    workdir = tempfile.mkdtemp(prefix="mojo-licenses-portable-")
    try:
        for rel in (WITNESS_SOURCE_REL, NOCALL_SOURCE_REL):
            dest = os.path.join(replica, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            # A1: the declared originals are this case's provenance
            # inputs (the replica is derived from them), so copy
            # through the consumed buffers, not the raw paths.
            original = os.path.join(previous, rel)
            with guest_proc.open_consumed(original, "rb") as handle:
                data = handle.read()
            with open(dest, "wb") as handle:
                handle.write(data)
            shutil.copymode(original, dest)
        REPO_ROOT = replica
        witness = build_control(
            WITNESS_SOURCE_REL, workdir, "witness", WITNESS_OBJECT_HASH
        )
        nocall = build_control(
            NOCALL_SOURCE_REL, workdir, "nocall", NOCALL_OBJECT_HASH
        )
        assert sha256_file(witness) == WITNESS_OBJECT_HASH
        assert sha256_file(nocall) == NOCALL_OBJECT_HASH
        assert license_bytes_of(witness) == APACHE.encode("ascii") + b"\x00"
        assert license_bytes_of(nocall) == APACHE.encode("ascii") + b"\x00"
    finally:
        REPO_ROOT = previous
        shutil.rmtree(workdir)
        shutil.rmtree(replica)
    print("PASS portability: fixtures rebuild byte-identically elsewhere")


_FAKE_SLEEPER = """\
import os
import subprocess
import sys
import time
child = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(300)"]
)
with open(os.environ["MOJOBPF_FAKE_PIDFILE"], "w") as handle:
    handle.write(str(child.pid))
print("MOJOBPF-PARTIAL-MARKER", flush=True)
time.sleep(300)
"""


def _pid_dead(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    try:
        with open("/proc/%d/stat" % pid, "r", encoding="utf-8") as handle:
            state = handle.read().rsplit(")", 1)[1].split()[0]
    except OSError:
        return True
    return state in ("Z", "X")


def test_runner_cancels_owned_group_on_timeout():
    """Control: the direct runner kills its group on timeout.

    Host-only (no guest): a fake sleeper with a grandchild is
    run through the same ``run_guest`` helper the guest boot
    uses; the timeout must kill the whole owned group (child
    and grandchild) instead of orphaning it.
    """
    scratch = tempfile.mkdtemp(prefix="mojo-licenses-cancel-")
    pidfile = os.path.join(scratch, "grandchild.pid")
    sleeper = os.path.join(scratch, "sleeper.py")
    with open(sleeper, "w", encoding="utf-8") as handle:
        handle.write(_FAKE_SLEEPER)
    saved = os.environ.get("MOJOBPF_FAKE_PIDFILE")
    os.environ["MOJOBPF_FAKE_PIDFILE"] = pidfile
    try:
        try:
            run_guest([sys.executable, sleeper], scratch, 5)
        except EnvironmentFailure as exc:
            assert "timed out after 5s" in str(exc), exc
            assert "killed and reaped" in str(exc), exc
            assert "MOJOBPF-PARTIAL-MARKER" in str(exc), exc
        else:
            raise AssertionError("the sleeper must time out")
        with open(pidfile, "r", encoding="utf-8") as handle:
            grandchild = int(handle.read().strip())
        deadline = time.monotonic() + 15
        while not _pid_dead(grandchild):
            assert time.monotonic() < deadline, (
                "grandchild %d survived the runner timeout"
                % grandchild
            )
            time.sleep(0.2)
    finally:
        if saved is None:
            os.environ.pop("MOJOBPF_FAKE_PIDFILE", None)
        else:
            os.environ["MOJOBPF_FAKE_PIDFILE"] = saved
        shutil.rmtree(scratch, ignore_errors=True)
    print(
        "PASS cancellation: runner timeout kills the owned group"
    )


_FAKE_MATRIX_GRANDCHILD = """\
import time
time.sleep(300)
"""


_FAKE_MATRIX_SLEEPER = """\
import os
import subprocess
import sys
import time
child = subprocess.Popen(
    [sys.executable, os.environ["MOJOBPF_FAKE_GRANDCHILD"]]
)
with open(os.environ["MOJOBPF_FAKE_PIDFILE"], "w") as handle:
    handle.write("%d %d" % (os.getpid(), child.pid))
time.sleep(300)
"""


_FAKE_MATRIX_SUITE = """\
import importlib.util
import os
import sys
spec = importlib.util.spec_from_file_location(
    "probe_target_suite", %(suite)r
)
target = importlib.util.module_from_spec(spec)
spec.loader.exec_module(target)
target.run_guest(
    [sys.executable, %(sleeper)r], %(stagedir)r, 300
)
"""


def _load_matrix_runner():
    spec = importlib.util.spec_from_file_location(
        "matrix_runner",
        os.path.join(REPO_ROOT, "ci", "run_vm_tests.py"),
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _kill_owned_pid(pid, marker):
    """SIGKILL one probe-owned pid after a command-line recheck.

    The pid was recorded from a child this probe spawned; the
    recheck keeps a recycled pid from signalling a foreign
    process. Best-effort: missing processes are already gone.
    """
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as handle:
            cmdline = handle.read().decode("utf-8", "replace")
    except OSError:
        return
    if marker not in cmdline:
        return
    try:
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        return
    deadline = time.monotonic() + 15
    while not _pid_dead(pid) and time.monotonic() < deadline:
        time.sleep(0.2)


def test_matrix_timeout_reaps_detached_guest():
    """Control: a matrix timeout reaps the suite's detached guest.

    Host-only (no guest): a fake suite boots a sleeper through
    this suite's real ``run_guest`` (new session, own group) and
    the real matrix ``run_suite`` times the suite out; the
    sleeper and its grandchild must not survive (a bare
    suite-group kill would orphan the detached guest).
    """
    matrix = _load_matrix_runner()
    scratch = tempfile.mkdtemp(prefix="mojo-licenses-matrix-")
    pidfile = os.path.join(scratch, "tree.pid")
    grandchild = os.path.join(scratch, "grandchild.py")
    sleeper = os.path.join(scratch, "sleeper.py")
    fakesuite = os.path.join(scratch, "fake_suite.py")
    with open(grandchild, "w", encoding="utf-8") as handle:
        handle.write(_FAKE_MATRIX_GRANDCHILD)
    with open(sleeper, "w", encoding="utf-8") as handle:
        handle.write(_FAKE_MATRIX_SLEEPER)
    with open(fakesuite, "w", encoding="utf-8") as handle:
        handle.write(
            _FAKE_MATRIX_SUITE
            % {
                "suite": os.path.abspath(__file__),
                "sleeper": sleeper,
                "stagedir": scratch,
            }
        )
    saved_pidfile = os.environ.get("MOJOBPF_FAKE_PIDFILE")
    saved_grandchild = os.environ.get("MOJOBPF_FAKE_GRANDCHILD")
    os.environ["MOJOBPF_FAKE_PIDFILE"] = pidfile
    os.environ["MOJOBPF_FAKE_GRANDCHILD"] = grandchild
    # run_suite admits only suite ids with a pinned case list;
    # register the probe id test-locally (removed afterwards)
    # so this control reaches the timeout path it probes. The
    # pinned production table is untouched, and the timeout
    # path never judges output against the registered cases.
    matrix.SUITE_CASES["probe-fake"] = ["probe-timeout-case"]
    try:
        record = matrix.run_suite(
            "probe-fake", fakesuite,
            {"id": "probe", "release": "v6.12",
             "kernel_release": "6.12.0-061200-generic"},
            scratch, 5, "probe", [],
        )
        assert record["timed_out"] is True, record
        assert record["outcome"] == "timeout", record
        with open(record["log"], "r", encoding="utf-8") as handle:
            assert "MATRIX TIMEOUT after 5s" in handle.read()
        with open(pidfile, "r", encoding="utf-8") as handle:
            owned = [int(pid) for pid in handle.read().split()]
        assert len(owned) == 2, owned
        deadline = time.monotonic() + 15
        for pid in owned:
            while not _pid_dead(pid):
                assert time.monotonic() < deadline, (
                    "owned process %d survived the matrix timeout"
                    % pid
                )
                time.sleep(0.2)
    finally:
        matrix.SUITE_CASES.pop("probe-fake", None)
        try:
            with open(pidfile, "r", encoding="utf-8") as handle:
                survivors = [
                    int(pid) for pid in handle.read().split()
                ]
        except (OSError, ValueError):
            survivors = []
        for pid in survivors:
            _kill_owned_pid(pid, scratch)
        if saved_pidfile is None:
            os.environ.pop("MOJOBPF_FAKE_PIDFILE", None)
        else:
            os.environ["MOJOBPF_FAKE_PIDFILE"] = saved_pidfile
        if saved_grandchild is None:
            os.environ.pop("MOJOBPF_FAKE_GRANDCHILD", None)
        else:
            os.environ["MOJOBPF_FAKE_GRANDCHILD"] = saved_grandchild
        shutil.rmtree(scratch, ignore_errors=True)
    print(
        "PASS matrix composition: suite timeout reaps the "
        "detached guest tree"
    )


def test_registry_names_witness_gpl_only():
    witness = helpers_module.lookup_helper(35)
    assert witness is not None
    assert witness.kernel_name == "bpf_get_current_task"
    assert witness.gpl_only is True
    assert witness.profiles == ()
    assert helpers_module.profile_helper_ids(PROFILE) == (1, 2, 3, 5, 8, 14, 130)
    print("PASS registry: witness 35 is GPL-only, admitted nowhere")


def test_witness_gate_verdict():
    fix = fixture()
    payload = license_bytes_of(fix["witness"])
    assert payload == APACHE.encode("ascii") + b"\x00", payload
    report = inspect_module.verify_object(
        fix["witness"], PROFILE, APACHE, APACHE
    )
    assert report.ok is False
    license_codes = [item.code for item in report.license]
    assert license_codes == ["MBPF709", "MBPF704"], license_codes
    preflight = report.license[0]
    assert "35" in preflight.explanation, preflight.explanation
    assert "bpf_get_current_task" in preflight.explanation
    assert repr(APACHE) in preflight.explanation
    assert (
        preflight.remedy == "restrict the program to non-GPL facilities"
    ), preflight.remedy
    unsupported_text = " ".join(
        item.explanation for item in report.unsupported
    )
    assert "helper ID 35" in unsupported_text, unsupported_text
    print("PASS gate: witness fails with MBPF709 + MBPF704")


def test_counter_gate_verdict():
    fix = fixture()
    payload = license_bytes_of(fix["counter"])
    assert payload == APACHE.encode("ascii") + b"\x00", payload
    report = inspect_module.verify_object(
        fix["counter"], PROFILE, APACHE, APACHE
    )
    assert report.ok is True, (
        [item.code for item in report.structural],
        [item.code for item in report.unsupported],
        [item.code for item in report.license],
    )
    assert report.structural == ()
    assert report.unsupported == ()
    assert report.license == ()
    print("PASS gate: qualified counter passes cleanly")


def test_declaration_never_rewritten():
    fix = fixture()
    validated = inspect_module.validate_declaration_pair(APACHE, APACHE)
    assert validated.kernel_license == APACHE
    assert validated.source_license == APACHE
    assert validated.expected_license_bytes == (
        APACHE.encode("ascii") + b"\x00"
    )
    assert license_bytes_of(fix["witness"]) == (
        validated.expected_license_bytes
    )
    assert license_bytes_of(fix["nocall"]) == (
        validated.expected_license_bytes
    )
    # The preflight remedy restricts the program; it never suggests
    # a declaration change, and neither layer rewrites the input.
    try:
        inspect_module.preflight_helper_licenses((35,), APACHE, PROFILE)
    except inspect_module.InspectionError as exc:
        assert exc.diagnostic.code == "MBPF709"
        assert "change" not in exc.diagnostic.remedy.lower()
        assert "GPL" not in exc.diagnostic.remedy.replace(
            "non-GPL", ""
        ), exc.diagnostic.remedy
    else:
        raise AssertionError("expected the preflight to refuse helper 35")
    print("PASS declarations: quoted unchanged, remedy restricts")


def test_kernel_rejects_gpl_only_helper():
    output = executed()
    assert "control: loaded+unloaded" in output
    assert "nocall-load-exit: 0" in output
    exit_line = None
    for line in output.splitlines():
        if line.startswith("witness-load-exit:"):
            exit_line = line.split("witness-load-exit:")[1].strip()
    assert exit_line is not None, "transcript has no witness exit line"
    assert exit_line != "0", "the witness must not load"
    log = witness_log(output)
    assert GPL_MARKER in log, log[-2000:]
    classification = classify_load_output(log, "", False)
    assert classification == "verifier", (classification, log[-2000:])
    assert "witness: rejected with the GPL marker" in output
    assert "cleanup: proven" in output
    print(
        "PASS kernel: witness rejected as %s (exit %s) with %r"
        % (classification, exit_line, GPL_MARKER)
    )


def guest_kernel(output):
    """Guest kernel release from the transcript (lane identity)."""
    for line in output.splitlines():
        if line.startswith("guest-kernel:"):
            return line.split("guest-kernel:")[1].strip()
    raise ProofFailure("guest transcript has no kernel line")


def print_board(output):
    """Print the license-proof board from the transcript."""
    release = vng_release()
    print("guest: %s kernel %s" % (release, guest_kernel(output)))
    print(
        "staged objects: witness=%s nocall=%s"
        % (WITNESS_OBJECT_HASH[:16], NOCALL_OBJECT_HASH[:16])
    )
    print(
        "staged sources: witness=%s nocall=%s"
        % (
            sha256_file(WITNESS_SOURCE)[:16],
            sha256_file(NOCALL_SOURCE)[:16],
        )
    )
    print(
        "registry: version=%d witness=%s"
        % (
            helpers_module.HELPER_REGISTRY_VERSION,
            helpers_module.lookup_helper(35),
        )
    )
    for line in output.splitlines():
        if line.startswith(
            (
                "tracepoint-probe:",
                "nocall-load-exit:",
                "witness-load-exit:",
                "control:",
                "witness:",
            )
        ):
            print("board %s" % line)
    print("board witness raw log:")
    for line in witness_log(output).splitlines():
        print("board | %s" % line)


CASE_NAMES = (
    "test_fixture_build_portable",
    "test_runner_cancels_owned_group_on_timeout",
    "test_matrix_timeout_reaps_detached_guest",
    "test_registry_names_witness_gpl_only",
    "test_witness_gate_verdict",
    "test_counter_gate_verdict",
    "test_declaration_never_rewritten",
    "test_kernel_rejects_gpl_only_helper",
    "test_guest_provenance",
)

# No denials: every case asserts exact guest behavior positively
# (the kernel case passes by observing the pinned rejection).
CASE_DENIALS = {}

_HELPERS_SOURCE = os.path.join(
    REPO_ROOT, "src", "mojobpf", "helpers.py"
)
_MATRIX_RUNNER = os.path.join(REPO_ROOT, "ci", "run_vm_tests.py")


# Durable inputs per case. executed() preserves the guest stage
# (_STAGE) and hands the closure off before any begin_case, so
# the kernel case declares the staged bytes it ran on; the
# WITNESS/NOCALL/COUNTER_OBJECT_HASH pins asserted at build time
# commit the same bytes independently.
CASE_INPUTS = {
    "test_fixture_build_portable": {
        "sources": [WITNESS_SOURCE, NOCALL_SOURCE],
        "objects": [],
        "corpus": [],
    },
    "test_runner_cancels_owned_group_on_timeout": {
        "sources": [("impl", __file__)],
        "objects": [],
        "corpus": [],
    },
    "test_matrix_timeout_reaps_detached_guest": {
        "sources": [("impl", __file__), ("impl", _MATRIX_RUNNER)],
        "objects": [],
        "corpus": [],
    },
    "test_registry_names_witness_gpl_only": {
        "sources": [("impl", _HELPERS_SOURCE)],
        "objects": [],
        "corpus": [],
    },
    "test_witness_gate_verdict": {
        "sources": [WITNESS_SOURCE],
        "objects": [],
        "corpus": [],
    },
    "test_counter_gate_verdict": {
        "sources": [COUNTER_SOURCE],
        "objects": [],
        "corpus": [],
    },
    "test_declaration_never_rewritten": {
        "sources": [WITNESS_SOURCE, NOCALL_SOURCE],
        "objects": [],
        "corpus": [],
    },
    "test_kernel_rejects_gpl_only_helper": {
        "sources": [WITNESS_SOURCE, NOCALL_SOURCE,
                    ("stage", "guest_helper_licenses.sh")],
        "objects": [("stage", "witness.bpf.o"),
                    ("stage", "nocall.bpf.o")],
        "corpus": [],
    },
    "test_guest_provenance": {
        "sources": [WITNESS_SOURCE, NOCALL_SOURCE,
                    ("stage", "guest_helper_licenses.sh")],
        "objects": [("stage", "witness.bpf.o"),
                    ("stage", "nocall.bpf.o")],
        "corpus": [],
    },
    "board": {
        "sources": [],
        "objects": [],
        "corpus": [],
    },
}


def _finish(rec, unavailable_seen=False):
    """Attach the guest transcript and finish the typed suite."""
    try:
        output = executed()
    except guest_proc.TargetLeaseRequired as exc:
        # A cached lease refusal finalizes explicitly as
        # lease-gated unavailable (A1M4-4): the class would
        # otherwise only be caught implicitly through its
        # AssertionError base.
        print("REQUIRED-UNAVAILABLE executed: %s" % exc)
        code = rec.finish(stage_dir=_STAGE, unavailable_seen=True)
        guest_proc.discard_owned_stages()
        return code
    except (
        EnvironmentFailure, guest_proc.HarnessEnvironment,
        ProofFailure, AssertionError,
        subprocess.TimeoutExpired,
    ):
        code = rec.finish(
            stage_dir=_STAGE, unavailable_seen=unavailable_seen
        )
        guest_proc.discard_owned_stages()
        return code
    rec.note_transcript("guest", output)
    code = rec.finish(
        stage_dir=_STAGE, unavailable_seen=unavailable_seen
    )
    guest_proc.discard_owned_stages()
    return code


def main():
    try:
        release = vng_release()
    except EnvironmentFailure as exc:
        print("ENVIRONMENT FAILURE in lane: %s" % exc)
        rec = guest_proc.SuiteRecorder(
            suite_id="verifier-licenses", suite_path=__file__,
            case_ids=list(CASE_NAMES) + ["board"],
            denials=CASE_DENIALS, inputs=CASE_INPUTS,
            lane_release="v6.12")
        # The lane is invalid, so nothing can run; the nominal
        # default lane lets the refusal seal a terminal record
        # (matrix runs always set a valid lane and embed the
        # matrix target instead).
        return rec.finish_unrun("invalid lane: %s" % exc)
    rec = guest_proc.SuiteRecorder(
        suite_id="verifier-licenses", suite_path=__file__,
        case_ids=list(CASE_NAMES) + ["board"],
        denials=CASE_DENIALS, inputs=CASE_INPUTS,
        lane_release=release)
    # Attestation context: fixture consumption reads route
    # through this recorder from here (warmup included).
    guest_proc.set_active_recorder(rec)
    if not __debug__:
        return rec.finish_unrun(
            "must not run under python -O (asserts stripped)"
        )
    failures = 0
    unavailable_seen = False
    # Stage before any begin_case: the begin seals must observe
    # the staged input bytes (bytes first seen after begin can
    # never back a PASS), so warm the cached run here. A warm
    # failure is ignored: each case body retries and records it
    # per case below.
    try:
        executed()
    except (
        EnvironmentFailure, guest_proc.HarnessEnvironment,
        ProofFailure, AssertionError, subprocess.TimeoutExpired,
        guest_proc.TargetLeaseRequired,
    ):
        pass
    for name in CASE_NAMES:
        func = globals()[name]
        rec.begin_case(name)
        try:
            hint = func()
        except guest_proc.HarnessEnvironment as exc:
            print("ENVIRONMENT FAILURE in %s: %s" % (name, exc))
            rec.end_case_infra(name, exc.stage, exc.availability)
            return _finish(rec, unavailable_seen)
        except EnvironmentFailure as exc:
            print("ENVIRONMENT FAILURE in %s: %s" % (name, exc))
            rec.end_case_infra(name, "INFRA", "UNKNOWN")
            return _finish(rec, unavailable_seen)
        except subprocess.TimeoutExpired as exc:
            print("ENVIRONMENT FAILURE in %s: timed out: %s" % (name, exc))
            rec.end_case_infra(name, "INFRA", "TOOLCHAIN_UNAVAILABLE")
            return _finish(rec, unavailable_seen)
        except guest_proc.TargetLeaseRequired as exc:
            print("REQUIRED-UNAVAILABLE %s: %s" % (name, exc))
            rec.end_case_not_run(name, "TARGET_RESOURCE_ABSENT")
            unavailable_seen = True
        except (AssertionError, ProofFailure) as exc:
            print("FAIL %s: %s" % (name, exc))
            rec.end_case_fail(name)
            failures += 1
        else:
            print("PASS %s" % name)
            rec.end_case_hint(name, hint)
    if failures:
        return _finish(rec, unavailable_seen)
    rec.begin_case("board")
    try:
        output = executed()
        print_board(output)
    except guest_proc.HarnessEnvironment as exc:
        print("ENVIRONMENT FAILURE in board: %s" % exc)
        rec.end_case_infra("board", exc.stage, exc.availability)
        return _finish(rec, unavailable_seen)
    except EnvironmentFailure as exc:
        print("ENVIRONMENT FAILURE in board: %s" % exc)
        rec.end_case_infra("board", "INFRA", "UNKNOWN")
        return _finish(rec, unavailable_seen)
    except subprocess.TimeoutExpired as exc:
        print("ENVIRONMENT FAILURE in board: timed out: %s" % exc)
        rec.end_case_infra("board", "INFRA", "TOOLCHAIN_UNAVAILABLE")
        return _finish(rec, unavailable_seen)
    except guest_proc.TargetLeaseRequired as exc:
        print("REQUIRED-UNAVAILABLE board: %s" % exc)
        rec.end_case_not_run("board", "TARGET_RESOURCE_ABSENT")
        return _finish(rec, True)
    except (AssertionError, ProofFailure) as exc:
        print("FAIL board: %s" % exc)
        rec.end_case_fail("board")
        return _finish(rec, unavailable_seen)
    print("PASS board")
    rec.end_case_pass("board")
    print(
        "helper licenses: preflight MBPF709 agrees with the kernel "
        "GPL rejection in one %s guest" % release
    )
    return _finish(rec, unavailable_seen)


if __name__ == "__main__":
    sys.exit(main())
