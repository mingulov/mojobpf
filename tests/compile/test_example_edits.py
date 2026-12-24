# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Small edits of the shipped ``xdp_counter`` example build and do what they say.

Each test changes a few lines of the example, builds it with ``mojobpf
build`` and runs the object in the interpreter over packets of 64, 64 and
10 bytes. Requires the pinned Mojo compiler, ``llc`` and ``bpftool``.
"""

import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "tests", "harness"),
                os.path.join(ROOT, "src")]

import driver  # noqa: E402
from bpf_interp import Machine  # noqa: E402

COUNTER = os.path.join(ROOT, "examples", "xdp_counter", "counter.mojo")
DROP, PASS = 1, 2
IMPORT = ("from mojobpf.maps import",
          "from mojobpf.packet import XdpCtx, packet_len, packet_short\n"
          "from mojobpf.maps import")
READ_AGAIN = """\
    var again = bpf_map_lookup(MapHandle.load().addr, key_slot())
    if again.is_null() or again.unsafe_value_ptr()[unsafe_offset=0] == 2:
        return Int32(1)
    return Int32(2)
"""

# name: edits of the program, edits of the manifest, the map and its number
# of entries, the final count, the three actions
EDITS = {
    "map-name": (
        [], [('"mojobpf_map0"', '"packet_count"')],
        ("packet_count", 1), 3, [PASS] * 3),
    "entry-name": (
        [("def xdp_entry(", "def count_packets(")],
        [('"xdp_entry"', '"count_packets"')],
        ("mojobpf_map0", 1), 3, [PASS] * 3),
    "256-entries": (
        [], [("max_entries = 1", "max_entries = 256")],
        ("mojobpf_map0", 256), 3, [PASS] * 3),
    "plus-2": (
        [("old + 1", "old + 2")], [],
        ("mojobpf_map0", 1), 6, [PASS] * 3),
    "plus-300": (
        [("old + 1", "old + 300")], [],
        ("mojobpf_map0", 1), 900, [PASS] * 3),
    "second-guard": (
        [IMPORT, ("    var slot = value_slot()",
                  "    if packet_short(XdpCtx.from_ctx(ctx), 14):\n"
                  "        return Int32(1)\n    var slot = value_slot()")], [],
        ("mojobpf_map0", 1), 2, [PASS, PASS, DROP]),
    "bytes": (
        [IMPORT, ("old + 1", "old + packet_len(XdpCtx.from_ctx(ctx))")], [],
        ("mojobpf_map0", 1), 138, [PASS] * 3),
    "read-after-update": (
        [("Int64(BPF_ANY))\n    return Int32(2)\n",
          "Int64(BPF_ANY))\n" + READ_AGAIN)], [],
        ("mojobpf_map0", 1), 3, [PASS, DROP, PASS]),
}


def edit(text, changes):
    for old, new in changes:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


@pytest.mark.parametrize("name", EDITS)
def test_an_edited_counter_builds_and_counts(tmp_path, name):
    program, manifest, (table, entries), count, actions = EDITS[name]
    source = tmp_path / "counter.mojo"
    with open(COUNTER, encoding="utf-8") as handle:
        source.write_text(edit(handle.read(), program))
    path = driver.build(str(source), str(tmp_path), "edited",
                        edit(driver.beside(COUNTER), manifest))

    assert driver.map_facts(path) == {table: (2, 4, 8, entries)}
    machine = Machine(path, forget_operands=True)
    assert [machine.run(bytes(n)) for n in (64, 64, 10)] == actions
    assert machine.nonzero(table) == {0: count}


def test_two_programs_with_maps_of_their_own(tmp_path):
    with open(COUNTER, encoding="utf-8") as handle:
        source = handle.read()
    project = tmp_path / "project"
    project.mkdir()
    (project / "all.mojo").write_text(source)
    (project / "each.mojo").write_text(
        source.replace("MapHandle", "PercpuHandle").replace(
            "def xdp_entry(", "def per_cpu("))
    text = driver.manifest("all.mojo", ("array", 5), ("percpu_array", 70000))
    program = text[text.index("[[programs]]"):text.index("[[maps]]")]
    (project / "mojobpf.toml").write_text(text.replace(
        program, program + program.replace("all.mojo", "each.mojo").replace(
            "xdp_entry", "per_cpu")))
    out = tmp_path / "out"
    done = subprocess.run(
        [sys.executable, "-m", "mojobpf", "build", "--manifest",
         str(project / "mojobpf.toml"), "--out-dir", str(out), "--lockfile",
         os.path.join(ROOT, "toolchains.lock.json")],
        env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src")),
        capture_output=True, text=True, timeout=200)
    assert done.returncode == 0, done.stderr
    assert driver.map_facts(str(out / "program.xdp_entry.bpf.o")) == {
        "mojobpf_map0": (2, 4, 8, 5)}
    assert driver.map_facts(str(out / "program.per_cpu.bpf.o")) == {
        "mojobpf_map1": (6, 4, 8, 70000)}
