# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""The five user projects of ``tests/packaging/*_consumer`` and their results.

Each project is what somebody outside this repository would write: a
manifest and a Mojo program against the public SDK. Two suites build them,
one with the installed package and one with the checkout on every kernel.
Both run the objects with ``projects_guest.py`` and compare here.
"""

import json
import os
import re
import shutil
import struct
import subprocess
import tomllib

import guest_proc
import tool_admission

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
HARNESS = os.path.join(REPO_ROOT, "tests", "harness")
NAMES = ("external", "hash", "reserve", "subprog", "uprobe")
CALLS = 500
SCRIPTS = ("projects_guest.py", "corpus_guest.py")
TOOLS = {
    "tracepoint_attach": (HARNESS, []),
    "syscall_workload": (HARNESS, ["-pthread"]),
    "ringbuf_drain": (HARNESS, []),
    "uprobe_attach": (HARNESS, []),
    # Probe offsets come from the symbol addresses, so no PIE.
    "consumer_target": (
        os.path.join(REPO_ROOT, "tests", "packaging", "uprobe_consumer"),
        ["-no-pie", "-fno-pie"],
    ),
}
STAGED = (*SCRIPTS, *TOOLS, "projects.json",
          *("%s.bpf.o" % name for name in NAMES))


def directory(name):
    return os.path.join(REPO_ROOT, "tests", "packaging", name + "_consumer")


def copy_project(name, target):
    """Copy manifest and program; return manifest, bytes of both."""
    with guest_proc.open_consumed(
        os.path.join(directory(name), "mojobpf.toml"), "rb"
    ) as handle:
        manifest = handle.read()
    document = tomllib.loads(manifest.decode())
    source = document["programs"][0]["source"]
    with guest_proc.open_consumed(
        os.path.join(directory(name), source), "rb"
    ) as handle:
        files = {"mojobpf.toml": manifest, source: handle.read()}
    os.makedirs(target)
    for file, data in files.items():
        with open(os.path.join(target, file), "wb") as handle:
            handle.write(data)
    return document, files


def take_object(name, out, stage, document, files):
    """Stage a built object whose evidence names exactly these inputs."""
    artifact = os.path.join(out, document["artifact"]["name"])
    with open(artifact + ".evidence.json", "rb") as handle:
        evidence = handle.read()
    source = document["programs"][0]["source"]
    guest_proc.verify_captured_project_inputs(
        evidence, manifest=("mojobpf.toml", files["mojobpf.toml"]),
        sources=[(source, files[source])],
    )
    shutil.copyfile(
        artifact + ".bpf.o", os.path.join(stage, name + ".bpf.o")
    )
    return evidence


def _compile(argv):
    done = subprocess.run(
        argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        timeout=300,
    )
    assert done.returncode == 0, "%s\n%s" % (argv, done.stdout)


def _file_offset(path, symbol):
    """Find where a function starts in the file of a program."""
    text = subprocess.run(
        ["objdump", "-dF", "--disassemble=" + symbol, path],
        stdout=subprocess.PIPE, text=True, check=True,
    ).stdout
    return int(re.search(
        r"<%s> \(File Offset: (0x[0-9a-f]+)\):" % symbol, text
    ).group(1), 16)


def stage_tools(stage):
    """Put the guest scripts, the C helpers and the plan into ``stage``."""
    for name in SCRIPTS:
        shutil.copyfile(
            os.path.join(HARNESS, name), os.path.join(stage, name)
        )
    for name, (folder, flags) in TOOLS.items():
        source = os.path.join(folder, name + ".c")
        guest_proc.compile_consumed(_compile, [
            "cc", "-O2", *flags, source, "-o", os.path.join(stage, name)
        ], source)
    target = os.path.join(stage, "consumer_target")
    watched = _file_offset(target, "watched_call")
    with open(os.path.join(stage, "projects.json"), "w") as handle:
        json.dump({"projects": NAMES, "calls": CALLS, "probes": {
            "match": (watched, 200, 97),
            "other argument": (watched, 100, 98),
            "never called": (_file_offset(target, "never_watched"), 200, 97),
        }}, handle)


GUEST_SCRIPT = """#!/bin/bash
set -u
export PYTHONDONTWRITEBYTECODE=1
cd "{stage}"
for i in 1 2 3 4 5 6; do echo "padding-$i: virtme-exec-drops-leading-bytes-0123456789abcdef"; done
{prologue}
echo "=== begin {script} ==="
echo "guest-kernel: $(uname -r)"
"$BPFTOOL" version | head -2
sha256sum {staged}
{commands}
/usr/bin/python3 projects_guest.py "$BPFTOOL" 2>&1
echo "=== end {script} ==="
"""


def write_script(stage, script, staged, env, commands=""):
    """Write the guest script; the projects run after ``commands``."""
    try:
        pins = tool_admission.stage_tool_pins(env)
    except tool_admission.ToolMissingError as exc:
        raise guest_proc.GuestMissing(str(exc))
    with open(os.path.join(stage, script), "w") as handle:
        handle.write(GUEST_SCRIPT.format(
            stage=stage, script=script, staged=" ".join(staged),
            commands=commands,
            prologue=tool_admission.render_prologue(pins) + "\n"
            + tool_admission.render_guest_mount(),
        ))
    os.chmod(stage, 0o755)


def boot(stage, script, release, run):
    """Run the script in a guest with ``run(argv)``; return its output.

    The guest must reach the end of the script and exit with 0.
    """
    code, output = run([
        "vng", "--run", release, *guest_proc.vng_accelerator_argv(),
        "--exec", "bash --norc %s" % os.path.join(stage, script),
    ])
    problem = "guest exit %d (stage %s):\n%s" % (code, stage, output[-4000:])
    verdict = guest_proc.classify_guest_exit(
        code, output, progress_banner="=== begin %s ===" % script
    )
    assert verdict != "proof", problem
    if verdict == "env" or "=== end %s ===" % script not in output:
        raise guest_proc.GuestMissing(problem)
    return output


def observations(output):
    """Return what the guest reported, by project, each exactly once."""
    try:
        records = [json.loads(line) for line in re.findall(
            r"^PROJECT (.*)$", output, re.MULTILINE
        )]
        names = [record.pop("name") for record in records]
    except (ValueError, KeyError) as exc:
        names = ["unreadable: %r" % exc]
    if sorted(names) != sorted(NAMES):
        raise guest_proc.GuestMissing(
            "want one result for each of %s, got %s:\n%s"
            % (", ".join(NAMES), names, output[-4000:])
        )
    return dict(zip(names, records))


def _same(name, seen, want):
    assert seen == want, "project %s: got %s, want %s" % (name, seen, want)


def _counter(name, seen, kind, keys):
    def table(value):
        return {
            "facts": [kind, 4, 8, len(keys)],
            "entries": {
                struct.pack("<I", key).hex(): [struct.pack("<Q", value).hex()]
                for key in keys
            },
        }

    _same(name, seen, {
        "returns": [2, 2], "maps": [table(41), table(42), table(43)],
    })


def _records(seen):
    roles = {role: int(tid) for role, tid in seen["roles"].items()}
    assert set(roles) == {"monitored", "excl1", "excl2", "observer"}, roles
    assert len(set(roles.values())) == 4, roles
    # Attempted, submitted, refused.
    _same("reserve", seen["counters"], [CALLS, CALLS, 0])
    drain = {line.split(" ")[0]: line.split()[1:] for line in seen["drain"]}
    assert drain.get("DRAINED", [])[:1] == [str(CALLS)], drain
    assert drain.get("DISCARDED") == ["0"], drain
    assert drain.get("RING") == ["0"] + [str(CALLS * 40)] * 2, drain
    data = bytes.fromhex(seen["frames"])
    assert len(data) == CALLS * 36, len(data)
    before = 0
    for index, record in enumerate(struct.iter_unpack("<IHHIIIQQ", data)):
        *fixed, cpu, sequence, clock = record
        _same("reserve", [*fixed, sequence],
              [32, 1, 32, roles["observer"], roles["monitored"], index])
        assert 0 <= cpu < seen["cpus"], record
        assert clock >= before, record
        before = clock


def check(name, seen, release):
    """Compare one project's observation with the exact results."""
    assert "error" not in seen, "project %s: %s" % (name, seen["error"])
    if name == "external":
        _counter(name, seen, 2, (0,))
    elif name == "hash":
        _counter(name, seen, 1, (0, 1))
    elif name == "subprog":
        # Linux 7 refuses to test-run a frame without an Ethernet header.
        short = 2 if release.startswith("v6.") else "errno 22"
        _same(name, seen, {"returns": [1, 2, 2], "short": short})
    elif name == "uprobe":
        _same(name, seen, {
            "match": {"calls": 200, "arguments": [97], "counted": 200},
            "other argument": {
                "calls": 100, "arguments": [98], "counted": 0,
            },
            "never called": {"calls": 200, "arguments": [97], "counted": 0},
        })
    else:
        _records(seen)


def case_inputs(names=NAMES):
    """The files behind a verdict, for the suite's record."""
    return {
        "sources": [
            os.path.join(directory(name), file) for name in names
            for file in sorted(os.listdir(directory(name)))
            if file.endswith((".mojo", ".toml", ".c"))
        ],
        "objects": [("stage", name + ".bpf.o") for name in names],
        "corpus": [("stage", "projects.json")],
    }
