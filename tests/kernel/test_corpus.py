# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Kernel proof: programs with source-declared maps behave like C.

Builds every program of ``tests/corpus`` with the build driver and its C
reference with clang, then boots one disposable guest that loads all of
them, sends the same packets through each and reads all maps back
(``tests/harness/corpus_guest.py``). Return values and map contents must
be equal. Three more facts keep that comparison honest: the packets must
bring about every declared outcome, a reference with a planted bug must
be told apart, and programs that are unsafe must build and then be
refused by the verifier for the expected reason.

The same guest runs the user projects of ``tests/packaging``, whose results
``tests/harness/projects.py`` states exactly. The installed package builds
them too, but on one kernel only.

Instructions are never compared. The verifier's instruction counts are
printed as information. ``tests/harness/corpus.py`` lists the programs
and explains the comparison.

Needs mojo, mojobpf-lower, llc, clang and vng. Runnable directly
(``python3 tests/kernel/test_corpus.py``); one guest boot for all cases.
"""

import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
sys.path.insert(0, os.path.join(REPO_ROOT, "tests", "harness"))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

import bpf_interp  # noqa: E402
import corpus  # noqa: E402
import guest_proc  # noqa: E402
import lane_lock  # noqa: E402
import projects  # noqa: E402
import tool_admission  # noqa: E402

SUITE_ID = "kernel-corpus"
VNG_RELEASE = os.environ.get("MOJOBPF_VNG_RELEASE", "v6.12")
VNG_TIMEOUT = int(os.environ.get("MOJOBPF_VNG_TIMEOUT", "900"))
BUILD_JOBS = min(4, os.cpu_count() or 1)
SCRIPT = "guest_corpus.sh"
# Three objects per compared program: ours, C, and C with its bug.
SIDES = ("ours", "c", "bug")
STAGED = (
    *projects.STAGED, "plan.json", SCRIPT,
    *("%s.%s.o" % (name, side)
      for name in sorted(corpus.PROGRAMS) for side in SIDES),
    *("%s.ours.o" % name for name in sorted(corpus.REFUSED)),
)


class EnvironmentFailure(Exception):
    """The toolchain or VM needed by this test is missing or broken."""


def _read(*parts):
    with guest_proc.open_consumed(
        os.path.join(corpus.CORPUS_DIR, *parts), "rb"
    ) as handle:
        return handle.read()


def _step(argv, **options):
    done = subprocess.run(
        argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        timeout=600, **options,
    )
    return done.returncode, done.stdout


def _drive(name, project, out):
    code, text = _step(
        [sys.executable, "-m", "mojobpf", "build",
         "--manifest", os.path.join(project, "mojobpf.toml"),
         "--out-dir", out, "--lockfile", tool_admission.toolchain_lock()],
        env=dict(os.environ, PYTHONPATH=os.path.join(REPO_ROOT, "src")),
        cwd=project,
    )
    if code != 0:
        raise AssertionError("program %s does not build:\n%s" % (name, text))


def _build_project(name, stage):
    folder = os.path.join(stage, "projects", name)
    out = os.path.join(stage, "out", "project-" + name)
    document, files = projects.copy_project(name, folder)
    _drive(name, folder, out)
    projects.take_object(name, out, stage, document, files)


def _build_ours(name, sources, stage):
    out = os.path.join(stage, "out", name)
    _drive(name, os.path.join(stage, "corpus", name), out)
    with open(os.path.join(out, name + ".evidence.json"), "rb") as handle:
        guest_proc.verify_captured_project_inputs(
            handle.read(),
            manifest=("mojobpf.toml", sources["mojobpf.toml"]),
            sources=[("prog.mojo", sources["prog.mojo"])],
        )
    built = os.path.join(out, name + ".bpf.o")
    program, = tomllib.loads(sources["mojobpf.toml"].decode())["programs"]
    # Only Linux 6.6 refuses such a loop; find it on every kernel.
    edge = bpf_interp.Machine(
        built, section=program["section"]
    ).refused_back_edge()
    if edge is not None:
        raise AssertionError(
            "program %s: instruction %d runs on into the start of its loop "
            "at %d, which Linux 6.6 refuses" % (name, *edge)
        )
    shutil.copyfile(built, os.path.join(stage, name + ".ours.o"))


def _build_c(name, stage):
    for side, flags in (("c", []), ("bug", ["-DPLANTED_BUG"])):
        code, text = _step(
            ["clang", "--target=bpf", "-mcpu=v3", "-O2", "-g", "-Wall",
             "-Werror", *flags, "-c", "ref.c",
             "-o", os.path.join(stage, "%s.%s.o" % (name, side))],
            cwd=os.path.join(stage, "corpus", name),
        )
        if code != 0:
            raise AssertionError(
                "the C reference of %s does not build:\n%s" % (name, text)
            )


def build_all(stage):
    """Build every object from one captured copy of the corpus."""
    os.mkdir(os.path.join(stage, "corpus"))
    with open(os.path.join(stage, "corpus", "bpf.h"), "wb") as handle:
        handle.write(_read("bpf.h"))
    jobs = []
    with concurrent.futures.ThreadPoolExecutor(BUILD_JOBS) as pool:
        for name in projects.NAMES:
            jobs.append(pool.submit(_build_project, name, stage))
        for name in sorted([*corpus.PROGRAMS, *corpus.REFUSED]):
            files = ["prog.mojo", "mojobpf.toml"]
            if name in corpus.PROGRAMS:
                files.append("ref.c")
            sources = {file: _read(name, file) for file in files}
            os.mkdir(os.path.join(stage, "corpus", name))
            for file, data in sources.items():
                path = os.path.join(stage, "corpus", name, file)
                with open(path, "wb") as handle:
                    handle.write(data)
            jobs.append(pool.submit(_build_ours, name, sources, stage))
            if name in corpus.PROGRAMS:
                jobs.append(pool.submit(_build_c, name, stage))
    failures = [str(job.exception()) for job in jobs if job.exception()]
    if failures:
        raise AssertionError("\n".join(failures))


def guest_plan():
    objects = []
    for name in sorted([*corpus.PROGRAMS, *corpus.REFUSED]):
        program = corpus.PROGRAMS.get(name)
        for side in SIDES if program else ("ours",):
            tag = "%s.%s" % (name, side)
            objects.append({
                "tag": tag, "object": tag + ".o",
                "kind": program.kind if program else "xdp",
            })
    return {
        "packets": {
            kind: [data.hex() for data in corpus.packets_for(kind)]
            for kind in ("xdp", "tc")
        },
        "objects": objects,
    }


GUEST_SCRIPT = """#!/bin/bash
set -u
export PYTHONDONTWRITEBYTECODE=1
cd "{stage}"
for i in 1 2 3 4 5 6; do echo "padding-$i: virtme-exec-drops-leading-bytes-0123456789abcdef"; done
{prologue}
echo "=== begin guest_corpus ==="
echo "guest-kernel: $(uname -r)"
"$BPFTOOL" version | head -2
sha256sum {staged}
/usr/bin/python3 corpus_guest.py "$BPFTOOL" plan.json 2>&1
/usr/bin/python3 projects_guest.py "$BPFTOOL" 2>&1
echo "=== end guest_corpus ==="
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
    """Build all objects, boot one guest, return the observations."""
    for tool in ("mojo", "llc", "clang", "vng"):
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)
    guest_proc.require_target_lease("guest_run")
    stage = guest_proc.owned_stage(prefix="mojo-corpus-", dir="/tmp")
    started = time.monotonic()
    build_all(stage)
    built = time.monotonic()
    try:
        pins = tool_admission.stage_tool_pins(
            {"PATH": os.environ.get("PATH", "")}
        )
    except tool_admission.ToolMissingError as exc:
        raise EnvironmentFailure(str(exc))
    projects.stage_tools(stage)
    with open(os.path.join(stage, "plan.json"), "w") as handle:
        json.dump(guest_plan(), handle)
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
         "--exec", "bash %s" % os.path.join(stage, SCRIPT)],
        stage, VNG_TIMEOUT,
    )
    print("built in %d s, guest ran for %d s" % (
        built - started, time.monotonic() - built
    ))
    seen = {}
    for line in re.findall(r"^CORPUS (\{.*\})\s*$", output, re.MULTILINE):
        record = json.loads(line)
        seen[record.pop("tag")] = record
    missing = [
        item["tag"] for item in guest_plan()["objects"]
        if item["tag"] not in seen
    ]
    if missing or "=== end guest_corpus ===" not in output:
        raise guest_proc.GuestMissing(
            "guest exit %d, no result for %s (stage %s):\n%s"
            % (code, ", ".join(missing), stage, output[-4000:])
        )
    return {"stage": stage, "output": output, "seen": seen}


_CACHED = {}


def executed():
    """Build and run once; a failure is remembered, not repeated."""
    if not _CACHED:
        try:
            _CACHED["run"] = guest_run()
        except Exception as exc:
            _CACHED["error"] = exc
    if "error" in _CACHED:
        raise _CACHED["error"]
    return _CACHED["run"]


def _ran(name, side):
    """The observation of one object that had to load and run."""
    record = executed()["seen"]["%s.%s" % (name, side)]
    who = "our object" if side == "ours" else "the C reference (%s)" % side
    if "error" in record:
        raise AssertionError(
            "program %s: %s did not run: %s" % (name, who, record["error"])
        )
    if not record["loaded"]:
        raise AssertionError("program %s: the kernel refused %s: %s\n%s" % (
            name, who, corpus.refusal(record["log"]), record["log"]
        ))
    return record


def _check_programs(check):
    """Apply ``check(name)`` to all programs and report every failure."""
    executed()
    failures = []
    for name in sorted(corpus.PROGRAMS):
        try:
            problem = check(name)
        except AssertionError as exc:
            problem = str(exc)
        if problem:
            failures.append(problem)
    assert not failures, "%d of %d programs failed\n%s" % (
        len(failures), len(corpus.PROGRAMS), "\n".join(failures)
    )


def _packets(name):
    return corpus.packets_for(corpus.PROGRAMS[name].kind)


def test_programs_match_c():
    seen = executed()["seen"]
    print("program: instructions the verifier processed, ours / C")
    for name in sorted(corpus.PROGRAMS):
        print("  %s: %s / %s" % (name, *(
            seen["%s.%s" % (name, side)].get("verified", "refused")
            for side in ("ours", "c")
        )))
    _check_programs(lambda name: corpus.difference(
        name, _ran(name, "ours"), _ran(name, "c"), _packets(name)
    ))


def test_packets_reach_every_outcome():
    _check_programs(
        lambda name: corpus.idle_branches(name, _ran(name, "c"))
    )


def test_planted_bugs_are_caught():
    def check(name):
        found = corpus.difference(
            name, _ran(name, "ours"), _ran(name, "bug"), _packets(name)
        )
        if found is None:
            return "program %s: the planted bug went unnoticed" % name
        print("caught: %s" % found)
        return None

    _check_programs(check)


def test_unsafe_programs_are_refused():
    for name, reason in sorted(corpus.REFUSED.items()):
        record = executed()["seen"][name + ".ours"]
        assert "error" not in record, (name, record)
        assert not record["loaded"], (
            "program %s: the kernel accepted it" % name
        )
        assert reason in record["log"], (
            "program %s: want the verifier to say %r:\n%s"
            % (name, reason, record["log"])
        )


def test_user_projects_give_exact_results():
    seen = projects.observations(executed()["output"])
    for name in projects.NAMES:
        projects.check(name, seen[name], VNG_RELEASE)


def test_guest_provenance():
    run = executed()
    try:
        lane_lock.check_booted_kernel(
            lane_lock.booted_kernel_from_output(run["output"]),
            REPO_ROOT, VNG_RELEASE,
        )
    except lane_lock.LaneLockError as exc:
        raise AssertionError("guest kernel must be locked: %s" % exc)
    for line in ("\npins left: False", "\nproject pins left: False"):
        assert line in run["output"], "the guest left pins behind"
    recorder = guest_proc.active_recorder()
    reported = guest_proc.parse_reported_hashes(run["output"])
    for name in STAGED:
        if recorder is None:
            with open(os.path.join(run["stage"], name), "rb") as handle:
                expected = hashlib.sha256(handle.read()).hexdigest()
        else:
            expected = recorder.consumed_staged_digest(name, run["stage"])
        assert expected is not None, "staged bytes missing for %s" % name
        assert reported.get(name) == expected, (
            "guest must report the consumed bytes of %s" % name
        )


def _case_inputs(names, sides):
    return {
        "sources": [corpus.HEADER] * ("c" in sides or "bug" in sides) + [
            os.path.join(corpus.CORPUS_DIR, name, file)
            for name in sorted(names)
            for file in ("prog.mojo", "mojobpf.toml", "ref.c")
            if file != "ref.c" or name in corpus.PROGRAMS
        ],
        "objects": [
            ("stage", "%s.%s.o" % (name, side))
            for name in sorted(names) for side in sides
        ],
        "corpus": [("stage", "plan.json")],
    }


CASE_DENIALS = {}
CASE_INPUTS = {
    "test_programs_match_c": _case_inputs(corpus.PROGRAMS, ("ours", "c")),
    "test_packets_reach_every_outcome": _case_inputs(
        corpus.PROGRAMS, ("c",)
    ),
    "test_planted_bugs_are_caught": _case_inputs(
        corpus.PROGRAMS, ("ours", "bug")
    ),
    "test_unsafe_programs_are_refused": _case_inputs(
        corpus.REFUSED, ("ours",)
    ),
    "test_user_projects_give_exact_results": projects.case_inputs(),
    "test_guest_provenance": _case_inputs(corpus.PROGRAMS, SIDES),
}


def _finish(rec, unavailable_seen=False):
    """Attach the guest transcript and finish the typed suite."""
    run = _CACHED.get("run")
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
    unavailable_seen = False
    try:
        executed()
    except (
        EnvironmentFailure, guest_proc.HarnessEnvironment,
        tool_admission.ToolAdmissionError, AssertionError,
        subprocess.TimeoutExpired,
    ):
        # Every case raises it again and reports it.
        pass
    for name in names:
        rec.begin_case(name)
        try:
            globals()[name]()
        except guest_proc.HarnessEnvironment as exc:
            print("ENVIRONMENT FAILURE in %s: %s" % (name, exc))
            rec.end_case_infra(name, exc.stage, exc.availability)
            return _finish(rec, unavailable_seen)
        except EnvironmentFailure as exc:
            print("ENVIRONMENT FAILURE in %s: %s" % (name, exc))
            rec.end_case_infra(name, "INFRA", "UNKNOWN")
            return _finish(rec, unavailable_seen)
        except tool_admission.ToolAdmissionError as exc:
            print("ADMISSION FAILURE in %s: %s" % (name, exc))
            rec.end_case_fail(name, "INFRA")
        except subprocess.TimeoutExpired as exc:
            print("ENVIRONMENT FAILURE in %s: timed out: %s" % (name, exc))
            rec.end_case_infra(name, "INFRA", "TOOLCHAIN_UNAVAILABLE")
            return _finish(rec, unavailable_seen)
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
