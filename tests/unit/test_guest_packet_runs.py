# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Hermetic tests for ci/guest_packet_runs.sh.

A stub bpftool emulates program load/run and map update/dump
against a state file while QS_CPUINFO points at fixture cpuinfo,
so the guest script's section output and failure modes are tested
without loading any BPF.
"""
import json
import os
import shutil
import subprocess

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(REPO_ROOT, "ci", "guest_packet_runs.sh")

CPUINFO = "processor\t: 0\nmodel name\t: Intel(R) Core(TM) i7-8565U CPU @ 1.80GHz\n"

STUB = """#!/bin/bash
printf '%s\\n' "$*" >>"$BPFTOOL_LOG"
if [ "$1" = "-j" ] && [ "$2" = "map" ] && [ "$3" = "show" ]; then
    printf '[{"id": 7, "name": "mojobpf_map0"}]\\n'
elif [ "$1" = "prog" ] && [ "$2" = "load" ]; then
    touch "$4"
elif [ "$1" = "map" ] && [ "$2" = "update" ]; then
    printf '0' >"$BPFTOOL_STATE"
elif [ "$1" = "prog" ] && [ "$2" = "run" ]; then
    prev=""
    for arg in "$@"; do
        if [ "$prev" = "repeat" ]; then count=$arg; fi
        prev=$arg
    done
    printf '%d' $(($(cat "$BPFTOOL_STATE") + count)) >"$BPFTOOL_STATE"
    printf 'Return value: %s, duration (average): 100ns\\n' "$BPFTOOL_RETURN"
elif [ "$1" = "-j" ] && [ "$2" = "map" ] && [ "$3" = "dump" ]; then
    python3 -c 'import json, struct, sys; print(json.dumps([{"key": ["0x00"] * 4, "value": ["0x%02x" % b for b in struct.pack("<Q", int(sys.argv[1]))]}], indent=4))' "$(cat "$BPFTOOL_STATE")"
else
    exit 3
fi
"""


def _stage(tmp_path):
    staged = tmp_path / "stage"
    staged.mkdir()
    stub = staged / "bpftool"
    stub.write_text(STUB)
    stub.chmod(0o755)
    cpuinfo = staged / "cpuinfo"
    cpuinfo.write_text(CPUINFO)
    state = staged / "state"
    state.write_text("0")
    log = staged / "argv.log"
    log.write_text("")
    obj = staged / "counter.bpf.o"
    obj.write_text("")
    pin = staged / "qs-counter"
    env = dict(os.environ, QS_CPUINFO=str(cpuinfo), BPFTOOL=str(stub),
               BPFTOOL_STATE=str(state), BPFTOOL_LOG=str(log), BPFTOOL_RETURN="2")
    return staged, env, log, pin


def _run(staged, env, *args):
    return subprocess.run(["bash", SCRIPT, str(staged), str(staged / "counter.bpf.o"),
                           str(staged / "qs-counter"), "mojobpf_map0", *args],
                          capture_output=True, text=True, env=env, timeout=120)


def _dump_values(stdout):
    dumps = [json.loads(line) for line in stdout.splitlines() if line.startswith("[")]
    values = []
    for dump in dumps:
        raw = dump[0]["value"]
        values.append(int.from_bytes(bytes(int(item, 16) for item in raw), "little"))
    return dumps, values


def test_bursts_share_one_map_and_report_values(tmp_path):
    staged, env, log, pin = _stage(tmp_path)
    result = _run(staged, env, "3", "5")
    assert result.returncode == 0, result.stderr
    sections = [line for line in result.stdout.splitlines() if line.startswith("==")]
    assert sections == ["== cpu ==", "== load ==", "== run x3 ==", "== map after x3 ==",
                        "== run x5 ==", "== map after x5 ==", "== unload =="]
    assert "model name\t: Intel(R) Core(TM) i7-8565U CPU @ 1.80GHz" in result.stdout.splitlines()
    returns = [line for line in result.stdout.splitlines() if line.startswith("Return value:")]
    assert returns == ["Return value: 2, duration (average): 100ns"] * 2
    dumps, values = _dump_values(result.stdout)
    assert len(dumps) == 2
    assert values == [3, 8]
    calls = log.read_text().splitlines()
    load_at = next(i for i, call in enumerate(calls) if call.startswith("prog load "))
    init_at = next(i for i, call in enumerate(calls) if call.startswith("map update "))
    runs_at = [i for i, call in enumerate(calls) if call.startswith("prog run ")]
    assert load_at < init_at < runs_at[0] < runs_at[1]
    assert "repeat 3" in calls[runs_at[0]] and "repeat 5" in calls[runs_at[1]]
    assert not pin.exists()


def test_refuses_short_return(tmp_path):
    staged, env, _log, _pin = _stage(tmp_path)
    env["BPFTOOL_RETURN"] = "1"
    result = _run(staged, env, "3", "5")
    assert result.returncode != 0
    assert "XDP_PASS" in result.stderr


def test_refuses_bad_repeats(tmp_path):
    staged, env, _log, _pin = _stage(tmp_path)
    for first, second in (("0", "5"), ("3", "0"), ("x", "5"), ("3", "-1"), ("03", "5")):
        result = _run(staged, env, first, second)
        assert result.returncode != 0, (first, second)
        assert "positive integers" in result.stderr, (first, second)


def test_refuses_missing_python3(tmp_path):
    staged, env, _log, _pin = _stage(tmp_path)
    bindir = tmp_path / "no-python"
    bindir.mkdir()
    for tool in ("bash", "grep", "mktemp", "head", "rm"):
        os.symlink(shutil.which(tool), bindir / tool)
    env["PATH"] = str(bindir)
    result = _run(staged, env, "3", "5")
    assert result.returncode != 0
    assert "python3 is missing" in result.stderr
