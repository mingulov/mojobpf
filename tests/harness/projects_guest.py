# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Run the example user projects in a disposable guest and report results.

usage: projects_guest.py BPFTOOL

The current directory is the stage that ``projects.py`` fills: one object
per project, the C helpers and ``projects.json``. For each project one line
``PROJECT {json}`` reports what the program did, or the error.
``projects.py`` compares that with the exact values.

Standard library only. Never run this outside a disposable guest.
"""

import contextlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corpus_guest  # noqa: E402

ROOT = "/sys/fs/bpf/mojobpf-projects"
FRAME = bytes(60)


def u32(value):
    return struct.pack("<I", value)


def u64(value):
    return struct.pack("<Q", value)


def cell(table, key):
    """Read one u64 of an array; the reader leaves out zeros."""
    found = table.read()["entries"].get(u32(key).hex(), ["00"])
    return int.from_bytes(bytes.fromhex(found[0]), "little")


def count(program, table, keys):
    """Store 41 under every key, run twice, read the map each time."""
    for key in keys:
        table.store(u32(key), u64(41))
    seen, returns = [table.read()], []
    for _ in range(2):
        returns += corpus_guest.run_packets(program, [FRAME])
        seen.append(table.read())
    return {"returns": returns, "maps": seen}


def verdicts(program):
    frames = [FRAME[:14] + bytes([value]) + FRAME[15:] for value in (2, 1, 0)]
    returns = corpus_guest.run_packets(program, frames)
    try:
        short = corpus_guest.run_packets(program, [bytes(10)])[0]
    except OSError as error:
        short = "errno %d" % error.errno
    return {"returns": returns, "short": short}


@contextlib.contextmanager
def attached(*command):
    """Hold an attachment open with one of the C helpers."""
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as holder:
        line = holder.stdout.readline()
        if not line.startswith("ATTACHED "):
            raise ValueError("%s: %s" % (command[0], line))
        yield
        holder.stdin.close()
        rest = holder.stdout.read()
        if holder.wait() != 0 or "DETACHED" not in rest:
            raise ValueError("%s did not detach: %s" % (command[0], rest))


def reserve(table, work, calls):
    paths = [os.path.join(work, name) for name in ("tids", "go", "done")]
    tids, go, done = paths
    os.mkfifo(go)
    os.mkfifo(done)
    with attached("./tracepoint_attach", ROOT + "/programs/trace_entry",
                  "syscalls", "sys_enter_getpid"):
        worker = subprocess.Popen([
            "./syscall_workload", "--monitored", str(calls),
            "--excluded", str(calls), "--phase", "full", "--tid-file", tids,
            "--go-fifo", go, "--done-fifo", done,
        ])
        roles = {}
        while len(roles) < 4:
            if worker.poll() is not None:
                raise ValueError("the workload ended: %d" % worker.returncode)
            time.sleep(0.05)
            if os.path.exists(tids):
                with open(tids) as handle:
                    # A line without its end is still being written.
                    roles = dict(line.split() for line in handle
                                 if line.endswith("\n"))
        for key, value in enumerate((int(roles["monitored"]), 0, 0, 0)):
            table.store(u32(key), u64(value))
        with open(go, "w") as handle:
            handle.write("go\n")
        with open(done) as handle:
            handle.read()
        if worker.wait() != 0:
            raise ValueError("the workload failed")
        counters = [cell(table, key) for key in (1, 2, 3)]
    frames = os.path.join(work, "frames")
    drain = subprocess.run(
        ["./ringbuf_drain", "--map", ROOT + "/maps/mojobpf_map1",
         "--out", frames], stdout=subprocess.PIPE, text=True, check=True,
    )
    with open(frames, "rb") as handle:
        data = handle.read().hex()
    return {"roles": roles, "counters": counters, "cpus": os.cpu_count(),
            "drain": drain.stdout.splitlines(), "frames": data}


def probe(table, work, offset, calls, value):
    """Count the calls of one function whose argument is 97."""
    fifo = os.path.join(work, "arguments")
    os.mkfifo(fifo)
    stage = os.getcwd()
    with attached("./uprobe_attach", ROOT + "/programs/uprobe_entry", stage,
                  stage + "/consumer_target", hex(offset), "project"):
        table.store(u32(0), u64(97))
        table.store(u32(1), u64(0))
        target = subprocess.Popen(
            ["./consumer_target", str(calls), str(value), fifo]
        )
        with open(fifo, "rb") as handle:
            data = handle.read()
        if target.wait() != 0:
            raise ValueError("the probed program failed")
        passed = struct.unpack("<%dQ" % (len(data) // 8), data)
        return {"calls": len(passed), "arguments": sorted(set(passed)),
                "counted": cell(table, 1)}


@contextlib.contextmanager
def loaded(bpftool, name):
    """Load one object with fresh maps; yield program, map, scratch."""
    os.mkdir(ROOT)
    with tempfile.TemporaryDirectory() as work:
        try:
            load = subprocess.run(
                [bpftool, "prog", "loadall", name + ".bpf.o",
                 ROOT + "/programs", "pinmaps", ROOT + "/maps"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                errors="replace",
            )
            if load.returncode != 0:
                raise ValueError("the kernel refused it: "
                                 + corpus_guest.shorten(load.stdout))
            (entry,) = os.listdir(ROOT + "/programs")
            table = ROOT + "/maps/mojobpf_map0"
            yield (
                corpus_guest.open_pin("%s/programs/%s" % (ROOT, entry)),
                corpus_guest.Map(table, 1) if os.path.exists(table) else None,
                work,
            )
        finally:
            shutil.rmtree(ROOT, ignore_errors=True)


def run(bpftool, name, plan):
    if name == "uprobe":
        phases = {}
        for phase, arguments in plan["probes"].items():
            with loaded(bpftool, name) as (_, table, work):
                phases[phase] = probe(table, work, *arguments)
        return phases
    with loaded(bpftool, name) as (program, table, work):
        if name == "subprog":
            return verdicts(program)
        if name == "reserve":
            return reserve(table, work, plan["calls"])
        return count(program, table, (0, 1) if name == "hash" else (0,))


def main(argv):
    with open("projects.json", encoding="utf-8") as handle:
        plan = json.load(handle)
    corpus_guest.mount_tracing()
    for name in plan["projects"]:
        try:
            seen = run(argv[1], name, plan)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            seen = {"error": "%s: %s" % (type(error).__name__, error)}
        print("PROJECT " + json.dumps({"name": name, **seen}), flush=True)
    print("project pins left: %s" % os.path.exists(ROOT), flush=True)


if __name__ == "__main__":
    main(sys.argv)
