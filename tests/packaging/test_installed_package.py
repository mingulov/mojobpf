# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Does the installed package work for somebody outside this repository?

Builds a wheel of this tree, installs it without an index into a new
virtual environment and builds the five projects of
``tests/packaging/*_consumer`` with the installed command, each in a folder
of its own. One guest then loads all objects and must give the exact
results in ``tests/harness/projects.py``.

Mojo, LLVM, bpftool and ``mojobpf-lower`` are separate tools of the user.
They come from PATH (``mojobpf-lower`` also from MOJOBPF_LOWER) and must
lie outside the checkout; a lowerer inside it is copied out.

Runnable directly. The cases without a guest also run under pytest.
"""

import atexit
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
sys.path.insert(0, os.path.join(REPO_ROOT, "tests", "harness"))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

import guest_proc  # noqa: E402
import lane_lock  # noqa: E402
import packaging_source  # noqa: E402
import projects  # noqa: E402
import tool_admission  # noqa: E402

SUITE_ID = "packaging-installed"
VNG_RELEASE = os.environ.get("MOJOBPF_VNG_RELEASE", "v6.12")
VNG_TIMEOUT = int(os.environ.get("MOJOBPF_VNG_TIMEOUT", "900"))
SCRIPT = "guest_installed.sh"
STAGED = (*projects.STAGED, SCRIPT)
LICENSE = "Apache-2.0 WITH LLVM-exception"


class EnvironmentFailure(Exception):
    """The toolchain or VM needed by this test is missing or broken."""


def _run(argv, cwd, env=None):
    done = subprocess.run(
        argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, timeout=600,
    )
    return done.returncode, done.stdout


def _must(argv, cwd, env=None):
    code, text = _run(argv, cwd, env)
    assert code == 0, "%s: exit %d\n%s" % (argv, code, text)
    return text


def _in_checkout(path):
    return Path(path).resolve().is_relative_to(Path(REPO_ROOT).resolve())


def _user_environment(root):
    """What a user has: the new environment, own tools, no checkout."""
    lowerer = os.environ.get("MOJOBPF_LOWER") or shutil.which("mojobpf-lower")
    if not lowerer:
        raise EnvironmentFailure("mojobpf-lower not found")
    os.mkdir(os.path.join(root, "tools"))
    shutil.copy(lowerer, os.path.join(root, "tools", "mojobpf-lower"))
    path = [os.path.join(root, "venv", "bin"), os.path.join(root, "tools")]
    path += [
        entry for entry in os.environ.get("PATH", "").split(os.pathsep)
        if entry and not _in_checkout(entry)
    ]
    env = {"PATH": os.pathsep.join(path), "HOME": root, "LC_ALL": "C"}
    if "MODULAR_HOME" in os.environ:
        env["MODULAR_HOME"] = os.environ["MODULAR_HOME"]
    for tool in ("mojo", "llc", "bpftool"):
        if shutil.which(tool, path=env["PATH"]) is None:
            raise EnvironmentFailure(
                "%s not found on PATH outside the checkout" % tool
            )
    return env


def _build(run, name, out="out"):
    return _run(
        ["mojobpf", "build", "--manifest", "mojobpf.toml", "--out-dir", out,
         "--lockfile", "../toolchains.lock.json"],
        os.path.join(run["work"], name), run["env"],
    )


def _install_and_build():
    root = tempfile.mkdtemp(prefix="mojobpf-installed-")
    atexit.register(shutil.rmtree, root, ignore_errors=True)
    assert not _in_checkout(root), "the temporary folder is in the checkout"
    env = _user_environment(root)
    # Build from a copy, which is gone before the package is used.
    source = os.path.join(root, "source")
    packaging_source.copy_source_tree(Path(REPO_ROOT), Path(source))
    _must([sys.executable, "-m", "pip", "wheel", source, "--no-index",
           "--no-deps", "--no-build-isolation", "-w", root], root)
    shutil.rmtree(source)
    wheel, = Path(root).glob("*.whl")
    venv = os.path.join(root, "venv")
    _must([sys.executable, "-m", "venv", venv], root)
    _must([os.path.join(venv, "bin", "pip"), "install", "--no-index",
           str(wheel)], root, env)
    work = os.path.join(root, "work")
    os.mkdir(work)
    _must(["mojobpf", "lock", "--output", "toolchains.lock.json"], work, env)
    run = {"root": root, "venv": venv, "work": work, "env": env}
    run["projects"] = {
        name: projects.copy_project(name, os.path.join(work, name))
        for name in projects.NAMES
    }
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        run["builds"] = dict(zip(projects.NAMES, pool.map(
            lambda name: _build(run, name), projects.NAMES
        )))
    return run


GUEST_SCRIPT = """#!/bin/bash
set -u
export PYTHONDONTWRITEBYTECODE=1
cd "{stage}"
for i in 1 2 3 4 5 6; do echo "padding-$i: virtme-exec-drops-leading-bytes-0123456789abcdef"; done
{prologue}
echo "guest-kernel: $(uname -r)"
sha256sum {staged}
/usr/bin/python3 projects_guest.py "$BPFTOOL" 2>&1
echo "=== end guest_installed ==="
"""


def _run_guest(argv, stage, timeout):
    try:
        return guest_proc.run_owned(argv, stage, timeout)
    except guest_proc.GuestTimeout as exc:
        raise EnvironmentFailure(
            "vng guest run timed out after %ds (stage %s):\n%s"
            % (timeout, stage, exc.output[-4000:])
        )


def guest_run():
    """Boot one guest that runs the objects of all five projects."""
    guest_proc.require_target_lease("guest_run")
    if shutil.which("vng") is None:
        raise EnvironmentFailure("vng not found on PATH")
    run = installed()
    stage = guest_proc.owned_stage(prefix="mojobpf-installed-", dir="/tmp")
    for name, (document, files) in run["projects"].items():
        code, text = run["builds"][name]
        assert code == 0, "project %s does not build:\n%s" % (name, text)
        projects.take_object(
            name, os.path.join(run["work"], name, "out"), stage, document,
            files,
        )
    projects.stage_tools(stage)
    try:
        pins = tool_admission.stage_tool_pins(run["env"])
    except tool_admission.ToolMissingError as exc:
        raise EnvironmentFailure(str(exc))
    with open(os.path.join(stage, SCRIPT), "w") as handle:
        handle.write(GUEST_SCRIPT.format(
            stage=stage, staged=" ".join(STAGED),
            prologue=tool_admission.render_prologue(pins) + "\n"
            + tool_admission.render_guest_mount(),
        ))
    os.chmod(stage, 0o755)
    guest_proc.stage_consumed_for_guest(
        guest_proc.active_recorder(), stage, STAGED
    )
    code, output = _run_guest(
        ["vng", "--run", VNG_RELEASE, *guest_proc.vng_accelerator_argv(),
         "--exec", "bash --norc %s" % os.path.join(stage, SCRIPT)],
        stage, VNG_TIMEOUT,
    )
    if "=== end guest_installed ===" not in output:
        raise guest_proc.GuestMissing(
            "guest exit %d, no end (stage %s):\n%s"
            % (code, stage, output[-4000:])
        )
    return {"stage": stage, "output": output,
            "seen": projects.observations(output)}


_CACHED = {}


def _once(key, function):
    """Do a step once; a failure is remembered, not repeated."""
    if key not in _CACHED:
        try:
            _CACHED[key] = function(), None
        except Exception as exc:
            _CACHED[key] = None, exc
    value, error = _CACHED[key]
    if error is not None:
        raise error
    return value


def installed():
    return _once("installed", _install_and_build)


def executed():
    return _once("guest", guest_run)


def test_projects_build():
    run = installed()
    failures = [
        "project %s:\n%s" % (name, text)
        for name, (code, text) in run["builds"].items() if code != 0
    ]
    assert not failures, "\n".join(failures)
    for name, (document, _files) in run["projects"].items():
        out = os.path.join(run["work"], name, "out")
        artifact = document["artifact"]["name"]
        with open(os.path.join(out, artifact + ".evidence.json")) as handle:
            evidence = json.load(handle)
        stages = {item["stage"] for item in evidence["commands"]}
        assert {"build.frontend", "build.adapter", "build.backend"} <= stages
        compiler = evidence["inputs"]["compiler"]
        for item in ("mojo ", "llc ", "env PATH=sha256:"):
            assert any(line.startswith(item) for line in compiler), compiler
        for license_text, want in ((LICENSE, 0), ("MIT", 4)):
            code, text = _run(
                ["mojobpf", "inspect", artifact + ".bpf.o",
                 "--profile", document["target"]["profile"],
                 "--source-license", license_text,
                 "--kernel-license", license_text], out, run["env"],
            )
            assert code == want, (name, license_text, code, text)
            assert want == 0 or "MBPF704" in text, text


def test_command_uses_only_installed_files():
    run = installed()
    doctor = json.loads(_must(
        ["mojobpf", "doctor", "--json"], run["work"], run["env"]
    ))
    package = Path(doctor["package_path"]).resolve()
    assert package.is_relative_to(Path(run["venv"]).resolve()), package
    # Damage one installed file at a time. If the project still builds,
    # the command reads that file from somewhere else.
    for part in ("sdk/mojobpf/helpers.mojo", "adapter/mojo_ir_adapter.py"):
        path = package / "resources" / part
        assert path.is_file(), "the wheel has no %s" % part
        good = path.read_bytes()
        path.write_bytes(good + b"\ndamaged = = 1\n")
        try:
            code, text = _build(run, "external", "out-damaged")
        finally:
            path.write_bytes(good)
        assert code != 0, "a damaged %s went unnoticed" % part
        assert path.name in text, (part, text)


def test_nothing_names_the_checkout():
    run = installed()
    for name, value in run["env"].items():
        assert REPO_ROOT not in value, (name, value)
        for entry in value.split(os.pathsep):
            assert not os.path.isabs(entry) or not _in_checkout(entry), (
                name, entry
            )
    files = [path for path in Path(run["work"]).rglob("*") if path.is_file()]
    assert len([path for path in files if path.suffix == ".o"]) >= 5, files
    for path in files:
        data = path.read_bytes()
        assert os.fsencode(REPO_ROOT) not in data, path
        if path.name.endswith(".evidence.json"):
            assert os.fsencode(run["root"]) not in data, path


def test_nothing_works_without_the_package():
    run = installed()
    empty = os.path.join(run["root"], "empty-venv")
    _must([sys.executable, "-m", "venv", "--without-pip", empty], run["root"])
    code, text = _run(
        [os.path.join(empty, "bin", "python"), "-m", "mojobpf", "--help"],
        os.path.join(run["work"], "external"), run["env"],
    )
    assert code != 0 and "No module named mojobpf" in text, (code, text)


def _check(name):
    projects.check(name, executed()["seen"][name], VNG_RELEASE)


def test_kernel_result_external():
    _check("external")


def test_kernel_result_hash():
    _check("hash")


def test_kernel_result_reserve():
    _check("reserve")


def test_kernel_result_subprog():
    _check("subprog")


def test_kernel_result_uprobe():
    _check("uprobe")


def test_guest_provenance():
    run = executed()
    try:
        lane_lock.check_booted_kernel(
            lane_lock.booted_kernel_from_output(run["output"]),
            REPO_ROOT, VNG_RELEASE,
        )
    except lane_lock.LaneLockError as exc:
        raise AssertionError("guest kernel must be locked: %s" % exc)
    assert "project pins left: False" in run["output"], "pins left behind"
    reported = guest_proc.parse_reported_hashes(run["output"])
    for name in STAGED:
        with open(os.path.join(run["stage"], name), "rb") as handle:
            expected = hashlib.sha256(handle.read()).hexdigest()
        assert reported.get(name) == expected, (
            "the guest must report the staged bytes of %s" % name
        )


CASE_DENIALS = {}
CASE_INPUTS = {
    **{name: {**projects.case_inputs(), "objects": [], "corpus": []}
       for name in ("test_projects_build",
                    "test_command_uses_only_installed_files",
                    "test_nothing_names_the_checkout",
                    "test_nothing_works_without_the_package")},
    **{"test_kernel_result_" + name: projects.case_inputs([name])
       for name in projects.NAMES},
    "test_guest_provenance": projects.case_inputs(),
}


def _finish(rec, unavailable_seen):
    run, _error = _CACHED.get("guest", (None, None))
    if run:
        rec.note_transcript("guest", run["output"])
    code = rec.finish(
        stage_dir=run and run["stage"], unavailable_seen=unavailable_seen
    )
    guest_proc.discard_owned_stages()
    return code


def main():
    names = sorted(k for k in globals() if k.startswith("test_"))
    rec = guest_proc.SuiteRecorder(
        suite_id=SUITE_ID, suite_path=__file__, case_ids=names,
        denials=CASE_DENIALS, inputs=CASE_INPUTS, lane_release=VNG_RELEASE,
    )
    guest_proc.set_active_recorder(rec)
    if not __debug__:
        return rec.finish_unrun(
            "must not run under python -O (asserts stripped)"
        )
    try:
        executed()
    except Exception as exc:
        # Every case that needs it raises it again and reports it.
        print("setup: %s" % type(exc).__name__)
    unavailable_seen = False
    for name in names:
        rec.begin_case(name)
        try:
            globals()[name]()
        except guest_proc.HarnessEnvironment as exc:
            print("ENVIRONMENT FAILURE in %s: %s" % (name, exc))
            rec.end_case_infra(name, exc.stage, exc.availability)
            break
        except (EnvironmentFailure, subprocess.TimeoutExpired) as exc:
            print("ENVIRONMENT FAILURE in %s: %s" % (name, exc))
            rec.end_case_infra(name, "INFRA", "UNKNOWN")
            break
        except tool_admission.ToolAdmissionError as exc:
            print("ADMISSION FAILURE in %s: %s" % (name, exc))
            rec.end_case_fail(name, "INFRA")
        except guest_proc.TargetLeaseRequired as exc:
            print("REQUIRED-UNAVAILABLE %s: %s" % (name, exc))
            rec.end_case_not_run(name, "TARGET_RESOURCE_ABSENT")
            unavailable_seen = True
        except AssertionError as exc:
            print("FAIL %s: %s" % (name, exc))
            rec.end_case_fail(name)
        else:
            print("PASS %s" % name)
            rec.end_case_pass(name)
    return _finish(rec, unavailable_seen)


if __name__ == "__main__":
    sys.exit(main())
