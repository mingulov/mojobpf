# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Programs with source-declared maps, from Mojo source to object.

Accepted programs are built with the real driver and then executed in
the userspace interpreter (``tests/harness/bpf_interp.py``). Return
values and map contents are compared with a model written in Python, so
these tests hold for any correct code the compiler may emit. Refused
programs are checked for the code, the author's own source line and a
remedy. Nothing here loads a program into a kernel.

Requires the working Mojo compiler, ``mojobpf-lower`` and LLVM ``llc``.
"""

import importlib
import json
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests" / "harness"))
sys.path.insert(0, str(ROOT / "tests" / "core"))

from bpf_interp import KTIME, PID_TGID, Fault, Machine  # noqa: E402
from btfext_reader import read_relocations  # noqa: E402
from mojobpf import cli  # noqa: E402
from mojobpf.build import BuildRequest, build_project  # noqa: E402
from mojobpf.inspect import (  # noqa: E402
    object_map_key_sizes,
    object_map_specs,
    object_map_value_sizes,
    verify_object,
)

M64 = (1 << 64) - 1
DROP, PASS = 1, 2
TRACEPOINT = "tracepoint/syscalls/sys_enter_getpid"

PRELUDE = """\
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
from mojobpf.maps import (
    ArrayMap, HashMap, LruHashMap, Map, MapHandle, PercpuArrayMap,
    PercpuHashMap, key_slot,
)
from mojobpf.packet import (
    XDP_DROP, XdpCtx, addr_short, load_u8, load_u16_le, packet_addr,
    packet_base, packet_len, packet_short,
)

"""
SIGNATURE = (
    '@export\ndef {entry}(ctx: MutPointer[UInt8, MutAnyOrigin])'
    ' abi("C") -> Int32:\n'
)


def program(declarations, body, entry="program"):
    """One source file: declarations, then an entry with ``body``."""
    lines = "".join(
        "    %s\n" % line if line else "\n" for line in body.splitlines()
    )
    return (
        PRELUDE + declarations.strip() + "\n\n\n"
        + SIGNATURE.format(entry=entry) + lines
    )


GUARD = """\
var frame = XdpCtx.from_ctx(ctx)
if packet_short(frame, {need}):
    return Int32(XDP_DROP)
var data = packet_base(packet_addr(frame, 0))
"""


def manifest(entry, *, profile, program_type, section, maps="", core=False):
    return f"""\
schema_version = 1
[project]
name = "general"
[target]
profile = "{profile}"
core = {str(core).lower()}
[artifact]
name = "general"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"
[[programs]]
source = "prog.mojo"
entry = "{entry}"
program_type = "{program_type}"
section = "{section}"
{maps}"""


def map_table(name, kind="array", key="u32", value="u64", entries=4):
    return (
        f'[[maps]]\nname = "{name}"\nmap_type = "{kind}"\n'
        f'key_type = "{key}"\nvalue_type = "{value}"\n'
        f"max_entries = {entries}\n"
    )


def build(tmp_path, source, *, entry="program", profile="linux-bpfel-v3",
          program_type="xdp", section="xdp", maps="", modules=None,
          core=False):
    project = tmp_path / "project"
    project.mkdir()
    (project / "prog.mojo").write_text(source)
    for name, text in (modules or {}).items():
        (project / name).write_text(text)
    path = project / "mojobpf.toml"
    path.write_text(manifest(
        entry, profile=profile, program_type=program_type,
        section=section, maps=maps, core=core,
    ))
    return build_project(BuildRequest(
        manifest_path=str(path),
        out_dir=str(tmp_path / "out"),
        adapter_path=str(
            ROOT / "src/mojobpf/resources/adapter/adapter_service.py"
        ),
        lockfile_path=str(ROOT / "toolchains.lock.json"),
    ))


def execute(path, section):
    """Run over a few packets. The interpreter faults when the program uses
    a register or stack byte that it never set. Linux 6.6 must accept the
    program's loops."""
    machine = Machine(path, section=section, forget_operands=True)
    assert machine.refused_back_edge() is None
    for packet in packets(40):
        machine.run(packet, None if section == "xdp" else bytes(192))


def built(tmp_path, source, *, runs=True, **options):
    result = build(tmp_path, source, **options)
    assert result.success, [
        (d.code, d.explanation, d.location) for d in result.diagnostics
    ]
    assert [d for d in result.diagnostics if d.severity == "error"] == []
    path = tmp_path / "out" / "general.bpf.o"
    if runs:
        execute(path, options.get("section", "xdp"))
    return path


def facts(path):
    keys = object_map_key_sizes(str(path))
    values = object_map_value_sizes(str(path))
    return {
        name: (kind, keys[name], values[name], entries)
        for name, kind, entries in object_map_specs(str(path))
    }


def packets(count, seed=7):
    """Mixed lengths around every guard, mostly IPv4, few protocols."""
    rng = random.Random(seed)
    for _ in range(count):
        size = rng.choice((0, 13, 14, 19, 20, 33, 34, 35, 64, 300))
        data = bytearray(rng.randbytes(size))
        if size >= 14 and rng.random() < 0.8:
            data[12:14] = b"\x08\x00"
        if size >= 34 and rng.random() < 0.8:
            data[23] = rng.choice((1, 6, 17, 255))
        yield bytes(data)


def compare(path, model, names, *, count=400):
    """Run both sides over the same packets; return the machine."""
    machine = Machine(path, forget_operands=True)
    state = {name: {} for name in names}
    for packet in packets(count):
        assert machine.run(packet) == model(state, packet) & 0xFFFFFFFF, (
            packet.hex()
        )
    for name in names:
        assert machine.nonzero(name) == {
            k: v for k, v in state[name].items() if v
        }, name
    return machine


# --- accepted programs --------------------------------------------------


def test_a_kernel_field_with_a_map_declared_in_the_source(tmp_path):
    # The value is too small for the read on a real kernel; this only builds.
    source = program(
        'comptime seen = ArrayMap["seen", UInt64, 1]',
        """\
var found = seen.lookup(UInt32(0))
if not found:
    return 0
var v = core_read_task_pid(Pointer(to=found[]))
var ex = core_exists_task_scx()
if ex != 0:
    return Int32((v & 0xFFFF) | 0x10000)
return Int32(v & 0xFFFF)
""",
    ).replace(
        "from mojobpf.maps",
        "from mojobpf.core import core_exists_task_scx, core_read_task_pid\n"
        "from mojobpf.maps",
    )
    result = build(tmp_path, source, profile="linux-bpfel-v3-core",
                   core=True)
    assert result.success, [
        (d.code, d.explanation) for d in result.diagnostics
    ]
    path = tmp_path / "out" / "general.bpf.o"
    assert facts(path) == {"seen": (2, 4, 8, 1)}
    found = read_relocations(path.read_bytes())["relocations"]
    assert [(r["type"], r["kind_name"], r["member"]) for r in found] == [
        ("task_struct", "FIELD_BYTE_OFFSET", "pid"),
        ("task_struct", "FIELD_EXISTS", "scx"),
    ]

PROTOCOLS = program(
    """
comptime packets = ArrayMap["proto_packets", UInt64, 256]
comptime octets = ArrayMap["proto_bytes", UInt64, 256]
""",
    """\
var frame = XdpCtx.from_ctx(ctx)
if packet_short(frame, 34):
    return 2
var data = packet_base(packet_addr(frame, 0))
if load_u8(data, 12) != 0x08 or load_u8(data, 13) != 0x00:
    return 2
var protocol = UInt32(load_u8(data, 23))
var seen = packets.lookup(protocol)
if seen:
    seen[] += 1
var total = octets.lookup(protocol)
if total:
    total[] += packet_len(frame)
return 2
""",
    entry="count_protocols",
)


def bump(table, key, amount=1):
    table[key] = table.get(key, 0) + amount & M64
    return table[key]


def protocols_model(state, packet):
    if len(packet) >= 34 and packet[12:14] == b"\x08\x00":
        bump(state["proto_packets"], packet[23])
        bump(state["proto_bytes"], packet[23], len(packet))
    return PASS


def test_protocol_counter_with_two_maps_and_no_map_table(tmp_path):
    path = built(tmp_path, PROTOCOLS, entry="count_protocols")
    assert facts(path) == {
        "proto_packets": (2, 4, 8, 256), "proto_bytes": (2, 4, 8, 256),
    }
    compare(path, protocols_model, ("proto_packets", "proto_bytes"))


COUNTER = 'comptime hits = ArrayMap["{name}", UInt64, {entries}]'
COUNTER_BODY = """\
var frame = XdpCtx.from_ctx(ctx)
if packet_short(frame, {need}):
    return 1
var hit = hits.lookup({key})
if hit:
    hit[] += {amount}
{tail}return 2
"""


@pytest.mark.parametrize("edit", [
    dict(need=34),
    dict(amount="packet_len(frame)", model_amount=len),
    dict(entries=256, key=200, amount=300),
    dict(name="my_hits_2024", entry="count_everything", amount=2),
], ids=["guard", "bytes", "entries-and-300", "names"])
def test_small_edits_of_a_counter_build(tmp_path, edit):
    values = dict(name="hits", entries=1, need=14, key=0, amount=1, tail="",
                  entry="xdp_entry")
    values.update(edit)
    source = program(COUNTER.format(**values), COUNTER_BODY.format(**values),
                     entry=values["entry"])
    path = built(tmp_path, source, entry=values["entry"])

    def model(state, packet):
        if len(packet) < values["need"]:
            return DROP
        amount = values.get("model_amount", lambda _: values["amount"])
        bump(state[values["name"]], values["key"], amount(packet))
        return PASS

    compare(path, model, (values["name"],))


def test_read_after_update_changes_the_action(tmp_path):
    path = built(tmp_path, program(
        COUNTER.format(name="hits", entries=1),
        """\
var old = UInt64(0)
var hit = hits.lookup(0)
if hit:
    old = hit[]
_ = hits.update(0, old + 1)
var again = hits.lookup(0)
if again and again[] > 100:
    return 1
return 2
""",
    ))
    compare(
        path,
        lambda state, _: DROP if bump(state["hits"], 0) > 100 else PASS,
        ("hits",),
    )


def test_values_stay_live_across_lookup_update_and_delete(tmp_path):
    # More live values than there are callee-saved registers, so some of
    # them are spilled beside the key and value slots.
    path = built(tmp_path, program(
        'comptime seen = HashMap["seen", UInt32, UInt64, 8]',
        GUARD.format(need=34) + """\
var a = UInt32(load_u8(data, 23))
var b = UInt32(load_u8(data, 1))
var c = UInt32(load_u8(data, 2))
var d = UInt32(load_u8(data, 3))
var e = UInt32(load_u8(data, 4))
var f = UInt32(load_u8(data, 5))
var g = UInt32(load_u8(data, 6))
var status = Int64(0)
var hit = seen.lookup(a)
if hit:
    if hit[] >= 3:
        status = seen.delete(a)
    else:
        hit[] += 1
else:
    status = seen.update(a, 1)
var digest = ((a * 3 + b) ^ (c * 5 + d)) + ((e * 7 + f) ^ g)
if status != 0:
    digest += 1000000
return Int32(digest)
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        table, a = state["seen"], packet[23]
        b, c, d, e, f, g = packet[1:7]
        failed = 0
        if a in table:
            if table[a] >= 3:
                del table[a]
            else:
                table[a] += 1
        elif len(table) < 8:
            table[a] = 1
        else:
            failed = 1000000
        return ((a * 3 + b) ^ (c * 5 + d)) + ((e * 7 + f) ^ g) + failed

    compare(path, model, ("seen",))


def test_two_updates_keep_their_own_keys_and_values(tmp_path):
    # Keys and values of different widths, prepared before either call.
    path = built(tmp_path, program(
        """
comptime wide = HashMap["wide", UInt64, UInt16, 64]
comptime narrow = LruHashMap["narrow", UInt8, Int32, 64]
""",
        GUARD.format(need=20) + """\
var first = UInt64(load_u8(data, 0) & 15) << 40
var second = load_u8(data, 1) & 15
var half = load_u16_le(data, 2)
var word = Int32(load_u8(data, 4)) - 128
_ = narrow.update(second, word)
_ = wide.update(first, half)
_ = narrow.update(second ^ 1, word + 1)
if wide.lookup(first):
    return Int32(second)
return -1
""",
    ))

    def model(state, packet):
        if len(packet) < 20:
            return DROP
        second = packet[1] & 15
        word = packet[4] - 128
        state["narrow"][second] = word & 0xFFFFFFFF
        state["wide"][(packet[0] & 15) << 40] = packet[2] | packet[3] << 8
        state["narrow"][second ^ 1] = word + 1 & 0xFFFFFFFF
        return second

    assert facts(path) == {"wide": (1, 8, 2, 64), "narrow": (9, 1, 4, 64)}
    compare(path, model, ("wide", "narrow"))


def test_lookup_in_a_bounded_loop(tmp_path):
    path = built(tmp_path, program(
        'comptime seen = ArrayMap["byte_seen", UInt64, 256]',
        GUARD.format(need=14) + """\
var total = UInt64(0)
for i in range(14):
    var hit = seen.lookup(UInt32(load_u8(data, i)))
    if hit:
        hit[] += 1
        total = max(total, hit[])
if total > 50:
    return 1
return 2
""",
    ))

    def model(state, packet):
        if len(packet) < 14:
            return DROP
        top = max([bump(state["byte_seen"], b) for b in packet[:14]])
        return DROP if top > 50 else PASS

    compare(path, model, ("byte_seen",))


def backward_jumps(path):
    """Jumps to an earlier instruction, which only loops need."""
    return sum(
        op & 7 in (5, 6) and op not in (0x85, 0x95) and offset < 0
        for op, _, offset, _ in Machine(path).code
    )


SEARCH = program(
    'comptime listed = HashMap["listed", UInt8, UInt32, 64]',
    GUARD.format(need=20) + """\
for i in range(12):
    if listed.lookup(load_u8(data, i)):
        return Int32(10 + i)
_ = listed.update(load_u8(data, 12) & 63, 1)
return 2
""",
)


def test_short_search_loop_is_unrolled(tmp_path):
    path = built(tmp_path, SEARCH)
    assert backward_jumps(path) == 0

    def model(state, packet):
        if len(packet) < 20:
            return DROP
        for i in range(12):
            if packet[i] in state["listed"]:
                return 10 + i
        state["listed"][packet[12] & 63] = 1
        return PASS

    compare(path, model, ("listed",))


SORT = program(
    "from std.collections import Array\n"
    'comptime out = ArrayMap["out", UInt64, 8]',
    GUARD.format(need=20) + """\
var table = Array[UInt64, 8](uninitialized=True)
var cells = table.unsafe_ptr()
for i in range(8):
    cells[unsafe_offset=i] = UInt64(load_u8(data, i))
for i in range(7):
    for j in range(7 - i):
        var low = cells[unsafe_offset=j]
        var high = cells[unsafe_offset=j + 1]
        if low > high:
            cells[unsafe_offset=j] = high
            cells[unsafe_offset=j + 1] = low
for i in range(8):
    _ = out.update(UInt32(i), cells[unsafe_offset=i])
return Int32(cells[unsafe_offset=Int(load_u8(data, 9) & 7)])
""",
)


def test_nested_sort_on_the_stack_is_unrolled(tmp_path):
    path = built(tmp_path, SORT)
    assert backward_jumps(path) == 0

    def model(state, packet):
        if len(packet) < 20:
            return DROP
        ordered = sorted(packet[:8])
        state["out"] = dict(enumerate(ordered))
        return ordered[packet[9] & 7]

    compare(path, model, ("out",))


def test_long_loop_stays_a_loop(tmp_path):
    path = built(tmp_path, program(
        'comptime out = ArrayMap["out", UInt64, 1]',
        """\
var value = packet_len(XdpCtx.from_ctx(ctx))
for i in range(1000):
    value = (value ^ (value >> 7)) * 1103515245 + UInt64(i)
_ = out.update(0, value)
return 2
""",
    ))
    assert backward_jumps(path) > 0

    def model(state, packet):
        value = len(packet)
        for i in range(1000):
            value = (value ^ value >> 7) * 1103515245 + i & M64
        state["out"][0] = value
        return PASS

    compare(path, model, ("out",), count=20)


def test_only_jumps_close_a_loop(tmp_path):
    # The lookup and the result set before "break" make LLVM put the end of
    # the loop in front of its head. `built` checks that it does not stay.
    path = built(tmp_path, program(
        'comptime digits = ArrayMap["digits", UInt64, 16]',
        """\
var frame = XdpCtx.from_ctx(ctx)
var result = Int32(3)
for i in range(200):
    var byte = packet_addr(frame, UInt64(i))
    if addr_short(byte, frame, 1):
        result = 2
        break
    var count = digits.lookup(UInt32(load_u8(packet_base(byte), 0) & 15))
    if count:
        count[] += 1
return result
""",
    ))

    def model(state, packet):
        for byte in packet[:200]:
            bump(state["digits"], byte & 15)
        return 3 if len(packet) >= 200 else 2

    compare(path, model, ("digits",))


WAIT = program(
    'comptime m = HashMap["m", UInt64, UInt64, 64]',
    """\
var n = packet_len(XdpCtx.from_ctx(ctx))
_ = m.update(3, 3)
if n < 60:
    var i = UInt64(0)
    while i < 50 and not m.lookup(i):
        i += 1
    return 2
_ = m.update(3, 4)
return 2
""",
)


def test_backend_runs_again_for_a_loop_that_linux_6_6_refuses(tmp_path):
    result = build(tmp_path, WAIT)
    assert result.success and result.diagnostics == ()
    evidence = json.loads(
        (tmp_path / "out" / "general.evidence.json").read_text())
    runs = [
        " ".join(c["argv"]) for c in evidence["commands"]
        if "-filetype=obj" in c["argv"]
    ]
    assert len(runs) == 2 and "-disable" not in runs[0]
    assert "-disable-block-placement -disable-branch-fold" in runs[1]
    path = tmp_path / "out" / "general.bpf.o"
    compare(path, lambda s, p: s["m"].update({3: 3 + (len(p) >= 60)}) or PASS,
            ("m",))
    assert Machine(path).refused_back_edge() is None


def test_a_loop_that_linux_6_6_refuses_is_named(tmp_path, monkeypatch):
    # No program is known that keeps such a loop, so spoil the second run.
    monkeypatch.setattr("mojobpf.build.KEEP_BLOCK_ORDER", ())
    result = build(tmp_path, WAIT)
    assert result.success and len(result.artifacts) == 2
    (warning,) = result.diagnostics
    assert (warning.code, warning.severity) == ("MBPF339", "warning")
    for word in ("'program'", "Linux 6.6 refuses", "6.12"):
        assert word in warning.explanation, warning


def test_long_loop_with_a_check_in_every_round(tmp_path):
    # The example of docs/sdk.md.
    path = built(tmp_path, program(
        'comptime out = ArrayMap["out", UInt64, 1]',
        """\
var frame = XdpCtx.from_ctx(ctx)
var total = UInt64(0)
for i in range(200):
    var byte = packet_addr(frame, UInt64(i))
    if addr_short(byte, frame, 1):
        break
    total += UInt64(load_u8(packet_base(byte), 0))
_ = out.update(0, total)
return 2
""",
    ))
    assert backward_jumps(path) > 0

    def model(state, packet):
        state["out"][0] = sum(packet[:200])
        return PASS

    compare(path, model, ("out",))


def test_per_cpu_maps(tmp_path):
    path = built(tmp_path, program(
        """
comptime slots = PercpuArrayMap["slots", UInt32, 4]
comptime table = PercpuHashMap["table", Int16, Int64, 32]
""",
        GUARD.format(need=14) + """\
var key = UInt32(load_u8(data, 0) & 3)
var slot = slots.lookup(key)
if slot:
    slot[] += 1
if table.update(Int16(key), -7, 1) != 0:
    return 3
return 2
""",
    ))

    def model(state, packet):
        if len(packet) < 14:
            return DROP
        key = packet[0] & 3
        bump(state["slots"], key)
        known = key in state["table"]
        state["table"][key] = -7 & M64
        return 3 if known else PASS

    assert facts(path) == {"slots": (6, 4, 4, 4), "table": (5, 2, 8, 32)}
    compare(path, model, ("slots", "table"))


def test_tracepoint_program_with_helpers(tmp_path):
    path = built(
        tmp_path,
        program(
            """
from mojobpf.events import bpf_get_current_pid_tgid, bpf_ktime_get_ns
comptime last_seen = HashMap["last_seen", UInt32, UInt64, 1024]
""",
            """\
var tgid = UInt32(bpf_get_current_pid_tgid() >> 32)
_ = last_seen.update(tgid, UInt64(bpf_ktime_get_ns()))
return 0
""",
            entry="on_getpid",
        ),
        entry="on_getpid", program_type="tracepoint", section=TRACEPOINT,
    )
    machine = Machine(path, section=TRACEPOINT)
    assert machine.run() == 0
    assert machine.read_map("last_seen") == {PID_TGID >> 32: KTIME}


def test_map_declared_in_a_project_module(tmp_path):
    path = built(
        tmp_path,
        program("from shared import hits", """\
var hit = hits.lookup(1)
if hit:
    hit[] += 1
return 2
""", entry="count"),
        entry="count",
        modules={"shared.mojo": (
            "# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception\n"
            "from mojobpf.maps import ArrayMap\n"
            'comptime hits = ArrayMap["hits", UInt64, 2]\n'
        )},
    )
    compare(path, lambda s, _: bump(s["hits"], 1) and PASS, ("hits",))


def test_a_shift_count_past_the_width_is_defined(tmp_path):
    # LLVM leaves such a shift undefined; BPF uses the low count bits.
    path = built(tmp_path, program(
        'comptime out = ArrayMap["out", UInt64, 1]',
        GUARD.format(need=14) + """\
_ = out.update(0, UInt64(3) << UInt64(load_u8(data, 0)))
return 2
""",
    ))

    def model(state, packet):
        if len(packet) < 14:
            return DROP
        state["out"][0] = 3 << (packet[0] & 63) & M64
        return PASS

    compare(path, model, ("out",))


def quotient(a, b):
    return a // b if b else 0


@pytest.mark.parametrize("body,row", [
    ("for i in range(4):\n    _ = out.update(UInt32(i), n / UInt64(i))",
     lambda n: {i: quotient(n, i) for i in range(4)}),
    ("for i in range(4):\n    var h = out.lookup(0)\n"
     "    if h:\n        h[] = n / UInt64(3 - i)", lambda n: {0: 0}),
    ("var m = UInt32(n)\nfor i in range(4):\n"
     "    _ = out.update(UInt32(i), UInt64(m / UInt32(i)))",
     lambda n: {i: quotient(n, i) for i in range(4)}),
    ("var sum = UInt64(0)\nfor i in range(4):\n    sum += n / UInt64(i)\n"
     "_ = out.update(0, sum)",
     lambda n: {0: sum(quotient(n, i) for i in range(4))}),
    ("for i in range(4):\n    _ = out.update(UInt32(i), n % UInt64(i))",
     lambda n: {i: n % i if i else 0 for i in range(4)}),
    ("_ = out.update(0, n / UInt64(0) + 1)", lambda n: {0: 1}),
    ("var d = UInt64(1)\nfor i in range(3):\n    if i == 1:\n"
     "        _ = out.update(0, n / d)\n    d = UInt64.MAX / UInt64(i)",
     lambda n: {0: 0}),
    ("var d = UInt64(1)\nfor i in range(3):\n"
     "    _ = out.update(UInt32(i), n / d)\n    d = UInt64.MAX / UInt64(i)",
     lambda n: {0: n, 1: 0, 2: 0}),
], ids=["counter", "reversed", "32-bit", "sum", "remainder", "literal",
        "divisor-from-the-round-before", "in-every-round"])
def test_division_by_zero_is_defined(tmp_path, body, row):
    # BPF defines x / 0 as 0, and so it is where Mojo keeps the division.
    path = built(tmp_path, program(
        'comptime out = ArrayMap["out", UInt64, 4]',
        "var n = packet_len(XdpCtx.from_ctx(ctx)) + 600\n" + body
        + "\nreturn 2\n",
    ))
    assert backward_jumps(path) == 0

    def model(state, packet):
        state["out"] = row(len(packet) + 600)
        return PASS

    compare(path, model, ("out",))


def test_signed_division(tmp_path):
    # Mojo rounds "//" down, and gives "%" the sign of the divisor. "/" of
    # two integers rounds toward zero.
    path = built(tmp_path, program(
        'comptime out = ArrayMap["out", UInt64, 8]',
        """\
var length = Int64(packet_len(XdpCtx.from_ctx(ctx)))
var x = length - 60
var y = Int32(length % 5) - 2
_ = out.update(0, UInt64(x // 7))
_ = out.update(1, UInt64(x % 7))
_ = out.update(2, UInt64(x / 7))
_ = out.update(3, UInt64(Int32(x) // y))
_ = out.update(4, UInt64(Int32(x) % y))
var third = UInt64(0)
for i in range(100):
    if i % 4 == 1:
        third += UInt64(i // 3)
_ = out.update(5, third)
return 2
""",
    ))

    def model(state, packet):
        x, y = len(packet) - 60, len(packet) % 5 - 2
        state["out"] = {i: v & (1 << 64) - 1 for i, v in enumerate((
            x // 7, x % 7, int(x / 7), x // y if y else 0, x % y if y else 0,
            sum(i // 3 for i in range(1, 100, 4)),
        ))}
        return PASS

    compare(path, model, ("out",))


@pytest.mark.parametrize("loop,rounds,unrolled", [
    ("for i in range(0, 12, 3):\n", range(0, 12, 3), False),
    ("for i in range(9, 0, -4):\n", range(9, 0, -4), False),
    ("for k in range(4):\n    var i = k * 3\n", range(0, 12, 3), True),
], ids=["up", "down", "multiplied"])
def test_loop_with_steps(tmp_path, loop, rounds, unrolled):
    # docs/sdk.md recommends the last form where a loop must not remain.
    path = built(tmp_path, program(
        'comptime seen = ArrayMap["seen", UInt64, 256]',
        GUARD.format(need=20) + loop + """\
    var hit = seen.lookup(UInt32(load_u8(data, i)))
    if hit:
        hit[] += 1
return 2
""",
    ))
    if unrolled:
        assert backward_jumps(path) == 0

    def model(state, packet):
        if len(packet) < 20:
            return DROP
        for i in rounds:
            bump(state["seen"], packet[i])
        return PASS

    compare(path, model, ("seen",))


def test_local_array_on_the_stack(tmp_path):
    path = built(tmp_path, program(
        "from std.collections import Array\n"
        'comptime out = ArrayMap["out", UInt64, 4]',
        GUARD.format(need=20) + """\
var table = Array[UInt64, 16](uninitialized=True)
var cells = table.unsafe_ptr()
for i in range(16):
    cells[unsafe_offset=i] = UInt64(load_u8(data, i)) * 3
_ = out.update(1, cells[unsafe_offset=Int(load_u8(data, 16) & 15)])
return Int32(cells[unsafe_offset=Int(load_u8(data, 17) & 15)])
""",
    ))

    def model(state, packet):
        if len(packet) < 20:
            return DROP
        state["out"][1] = packet[packet[16] & 15] * 3
        return packet[packet[17] & 15] * 3

    compare(path, model, ("out",))


def test_unset_array_elements_are_zero(tmp_path):
    path = built(tmp_path, program(
        "from std.collections import Array\n"
        'comptime out = ArrayMap["out", UInt64, 1]',
        GUARD.format(need=20) + """\
var table = Array[UInt64, 32](uninitialized=True)
var cells = table.unsafe_ptr()
cells[unsafe_offset=Int(load_u8(data, 0) & 31)] = 7
_ = out.update(0, cells[unsafe_offset=Int(load_u8(data, 1) & 31)])
return 2
""",
    ))

    def model(state, packet):
        if len(packet) < 20:
            return DROP
        state["out"][0] = 7 if (packet[0] ^ packet[1]) & 31 == 0 else 0
        return PASS

    compare(path, model, ("out",))


HEADER = """
@fieldwise_init
struct Header(TrivialRegisterPassable):
    var kind: UInt32
    var size: UInt64


@inline(.always)
def parse(data: MutPointer[UInt8, MutAnyOrigin]) -> %s:
    if load_u8(data, 12) == 8:
        return %s(3, UInt64(load_u8(data, 3)))
    return %s(1, 5)
"""


@pytest.mark.parametrize("result,make,kind,size", [
    ("Header", "Header", "found.kind", "found.size"),
    ("Tuple[UInt32, UInt64]", "Tuple[UInt32, UInt64]", "found[0]",
     "found[1]"),
], ids=["struct", "tuple"])
def test_helper_returns_several_values_from_two_places(
        tmp_path, result, make, kind, size):
    path = built(tmp_path, program(
        'comptime out = ArrayMap["out", UInt64, 4]\n\n'
        + HEADER % (result, make, make),
        GUARD.format(need=14) + "var found = parse(data)\n"
        f"_ = out.update({kind}, {size})\nreturn 2\n",
    ))

    def model(state, packet):
        if len(packet) < 14:
            return DROP
        key, value = (3, packet[3]) if packet[12] == 8 else (1, 5)
        state["out"][key] = value
        return PASS

    compare(path, model, ("out",))


def test_optional_from_an_inlined_helper(tmp_path):
    path = built(tmp_path, program(
        'comptime out = ArrayMap["out", UInt64, 1]\n\n' + """
@inline(.always)
def protocol(data: MutPointer[UInt8, MutAnyOrigin]) -> Optional[UInt64]:
    if load_u8(data, 12) != 8:
        return None
    return UInt64(load_u8(data, 3))
""",
        GUARD.format(need=14)
        + "_ = out.update(0, protocol(data).or_else(77))\nreturn 2\n",
    ))

    def model(state, packet):
        if len(packet) < 14:
            return DROP
        state["out"][0] = packet[3] if packet[12] == 8 else 77
        return PASS

    compare(path, model, ("out",))


def test_local_array_copied_by_value(tmp_path):
    path = built(tmp_path, program(
        "from std.collections import Array\n"
        'comptime out = ArrayMap["out", UInt64, 1]',
        GUARD.format(need=14) + """\
var first = Array[UInt64, 4](uninitialized=True)
var cells = first.unsafe_ptr()
for i in range(4):
    cells[unsafe_offset=i] = UInt64(load_u8(data, i))
var second = first.copy()
cells[unsafe_offset=0] = 999
_ = out.update(0, second.unsafe_ptr()[
    unsafe_offset=Int(load_u8(data, 5) & 3)])
return 2
""",
    ))

    def model(state, packet):
        if len(packet) < 14:
            return DROP
        state["out"][0] = packet[packet[5] & 3]
        return PASS

    compare(path, model, ("out",))


def test_missing_null_check_still_builds(tmp_path):
    # The kernel refuses this program, and so does the interpreter; the build
    # does not: it warns.
    source = program('comptime hits = ArrayMap["hits", UInt64, 1]',
                     "hits.lookup(0)[] += 1\nreturn 2\n")
    result = build(tmp_path, source)
    assert result.success, result.diagnostics
    (warning,) = result.diagnostics
    assert (warning.code, warning.severity) == ("MBPF340", "warning"), warning
    assert "'hits'" in warning.explanation, warning
    path, number, excerpt = warning.location.split(":", 2)
    assert path == str(tmp_path / "project" / "prog.mojo"), warning
    assert source.splitlines()[int(number) - 1] == excerpt[1:], warning
    assert "hits.lookup(0)[] += 1" in excerpt, warning
    with pytest.raises(Fault, match="before its test for null"):
        execute(tmp_path / "out" / "general.bpf.o", "xdp")


def test_every_way_to_build_shows_the_warning(tmp_path, capsys, monkeypatch):
    assert build(tmp_path, program(
        'comptime hits = ArrayMap["hits", UInt64, 1]',
        "hits.lookup(0)[] += 1\nreturn 2\n")).success
    path = str(tmp_path / "project" / "mojobpf.toml")
    lock = str(ROOT / "toolchains.lock.json")
    cli.main(["check", "--manifest", path, "--lockfile", lock])
    printed = capsys.readouterr()
    assert "compile OK" in printed.out, printed
    assert "MBPF340" in printed.out, printed
    monkeypatch.syspath_prepend(str(ROOT / "quickstart"))
    counter = importlib.import_module("counter")
    counter.compile_source(path, tmp_path / "quick", lock)
    printed = capsys.readouterr()
    assert "ELF inspection OK" in printed.out, printed
    assert "MBPF340" in printed.err, printed


def test_map_of_a_function_that_nothing_calls(tmp_path):
    result = build(tmp_path, program(
        """
comptime hits = ArrayMap["hits", UInt64, 1]
comptime gone = ArrayMap["gone", UInt64, 1]


@export
@no_inline
def other(x: UInt32) abi("C") -> UInt32:
    _ = gone.update(0, 1)
    return x
""", "_ = hits.update(0, 1)\nreturn 2\n"),
        profile="linux-bpfel-v3-subprog")
    (problem,) = result.diagnostics
    assert problem.code == "MBPF216", problem
    assert "'gone'" in problem.explanation, problem
    assert "nothing calls" in problem.explanation, problem
    assert "call the function or remove it" in problem.remedy, problem


def test_no_inline_function_under_the_subprogram_profile(tmp_path):
    built(
        tmp_path,
        program(
            """
comptime hits = ArrayMap["hits", UInt64, 8]


@no_inline
def pick(value: UInt64) -> UInt64:
    return (value * 7) & 7
""",
            GUARD.format(need=14) + """\
var hit = hits.lookup(UInt32(pick(UInt64(load_u8(data, 0)))))
if hit:
    hit[] += 1
return 2
""",
        ),
        profile="linux-bpfel-v3-subprog",
    )


def test_matching_map_table_is_accepted(tmp_path):
    path = built(
        tmp_path, PROTOCOLS, entry="count_protocols",
        maps=map_table("proto_packets", entries=256),
    )
    assert set(facts(path)) == {"proto_packets", "proto_bytes"}


def test_builds_are_reproducible(tmp_path):
    digests = set()
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
        digests.add(built(
            tmp_path / name, PROTOCOLS, entry="count_protocols",
        ).read_bytes())
    assert len(digests) == 1


# --- refused programs ---------------------------------------------------

HITS = 'comptime hits = ArrayMap["hits", UInt64, 4]'
COUNT = "_ = hits.update(0, 1)\nreturn 2\n"


def refused(tmp_path, source, **options):
    result = build(tmp_path, source, **options)
    assert not result.success and result.artifacts == ()
    errors = [d for d in result.diagnostics if d.severity == "error"]
    assert len(errors) == 1, errors
    return errors[0]


# name: (declarations, body, code, the author's line, words in the
# explanation, words in the remedy)
REFUSED = {
    "conflicting-facts": (
        'comptime a = ArrayMap["m", UInt64, 4]\n'
        'comptime b = ArrayMap["m", UInt64, 8]',
        "_ = a.update(0, 1)\n_ = b.update(0, 1)\nreturn 2\n",
        "MBPF336", "_ = b.update(0, 1)",
        ("'m'", "4 entries", "8 entries"), "one declaration",
    ),
    "name-with-space": (
        'comptime a = ArrayMap["my map", UInt64, 4]',
        "_ = a.update(0, 1)\nreturn 2\n",
        "MBPF335", "_ = a.update(0, 1)", ("'my map'",), "letters, digits",
    ),
    "name-with-dot": (
        'comptime a = ArrayMap["my.map", UInt64, 4]',
        "_ = a.update(0, 1)\nreturn 2\n",
        "MBPF335", "_ = a.update(0, 1)", ("'my.map'",), "letters, digits",
    ),
    "name-too-long": (
        'comptime a = ArrayMap["sixteen_letters_", UInt64, 4]',
        "_ = a.update(0, 1)\nreturn 2\n",
        "MBPF335", "_ = a.update(0, 1)", ("'sixteen_letters_'",),
        "at most 15",
    ),
    "zero-entries": (
        'comptime a = ArrayMap["m", UInt64, 0]',
        "_ = a.update(0, 1)\nreturn 2\n",
        "MBPF335", "_ = a.update(0, 1)", ("'m'", "max_entries"),
        "1 to 4294967295",
    ),
    "negative-entries": (
        'comptime a = HashMap["m", UInt32, UInt64, -5]',
        "_ = a.update(0, 1)\nreturn 2\n",
        "MBPF335", "_ = a.update(0, 1)", ("'m'", "max_entries"),
        "1 to 4294967295",
    ),
    "unknown-kind": (
        'comptime a = Map["m", "queue", UInt32, UInt64, 4]',
        "_ = a.update(0, 1)\nreturn 2\n",
        "MBPF335", "_ = a.update(0, 1)", ("'queue'",), "lru_hash",
    ),
    "array-with-wide-key": (
        'comptime a = Map["m", "array", UInt64, UInt64, 4]',
        "_ = a.update(0, 1)\nreturn 2\n",
        "MBPF335", "_ = a.update(0, 1)", ("'m'", "8 bytes"), "UInt32",
    ),
    "key-past-an-array": (
        'comptime a = ArrayMap["m", UInt64, 4]',
        "_ = a.update(4, 1)\nreturn 2\n",
        "MBPF307", "_ = a.update(4, 1)", ("key 4", "'m'", "4 entries"),
        "0 to 3",
    ),
    "key-past-a-per-cpu-array": (
        'comptime a = PercpuArrayMap["m", UInt64, 1]',
        "var hit = a.lookup(1)\nif hit:\n    hit[] += 1\nreturn 2\n",
        "MBPF307", "var hit = a.lookup(1)", ("key 1", "'m'", "1 entry"),
        "key 0",
    ),
    "name-of-the-entry": (
        'comptime a = ArrayMap["program", UInt64, 4]',
        "_ = a.update(0, 1)\nreturn 2\n",
        "MBPF336", "_ = a.update(0, 1)", ("'program'",), "another name",
    ),
    "address-as-value": (
        HITS,
        "_ = hits.update(0, UInt64(XdpCtx.from_ctx(ctx).data) + 8)\n"
        "return 2\n",
        "MBPF316", "_ = hits.update(0, UInt64(XdpCtx.from_ctx(ctx).data)",
        ("kernel address",), "length",
    ),
    "address-through-pointer": (
        HITS,
        "var hit = hits.lookup(0)\nif hit:\n"
        "    hit[] = UInt64(hits.lookup(1).raw)\nreturn 2\n",
        "MBPF316", "hit[] = UInt64(hits.lookup(1).raw)",
        ("kernel address",), "length",
    ),
    "address-as-key": (
        'comptime seen = HashMap["seen", UInt32, UInt64, 4]',
        "_ = seen.update(XdpCtx.from_ctx(ctx).data_end, 1)\nreturn 2\n",
        "MBPF316", "_ = seen.update(XdpCtx.from_ctx(ctx).data_end, 1)",
        ("kernel address",), "length",
    ),
    "address-returned": (
        HITS,
        "return Int32(hits.lookup(0).raw)\n",
        "MBPF316", "return Int32(hits.lookup(0).raw)",
        ("return", "kernel address"), "length",
    ),
    "float": (
        HITS,
        "var length = packet_len(XdpCtx.from_ctx(ctx))\n"
        "_ = hits.update(0, UInt64(Float64(length) * 0.5))\nreturn 2\n",
        "MBPF305", "_ = hits.update(0, UInt64(Float64(length) * 0.5))",
        ("floating-point",), "integer",
    ),
    "wide-integer": (
        HITS,
        "var length = packet_len(XdpCtx.from_ctx(ctx))\n"
        "_ = hits.update(0, UInt64((UInt128(length) * UInt128(length))"
        " >> 64))\nreturn 2\n",
        "MBPF305", "_ = hits.update(0, UInt64((UInt128(length)",
        ("128",), "64 bits",
    ),
    "unknown-call": (
        "from std.ffi import external_call\n" + HITS,
        '_ = external_call["bpf_trace", Int64](Int64(1))\n' + COUNT,
        "MBPF303", '_ = external_call["bpf_trace", Int64](Int64(1))',
        ("bpf_trace",), "SDK",
    ),
    "print": (
        HITS, 'print("hello")\n' + COUNT,
        "MBPF303", 'print("hello")', ("print",), "userspace",
    ),
    "foreign-assembly": (
        "from std.sys import inlined_assembly\n" + HITS,
        'inlined_assembly["r1 = 0", NoneType, constraints="~{r1}",'
        " has_side_effect=True]()\n" + COUNT,
        "MBPF306", 'inlined_assembly["r1 = 0"', ("assembly",), "SDK",
    ),
    "largest-of-three": (
        HITS,
        "var length = packet_len(XdpCtx.from_ctx(ctx))\n"
        "_ = hits.update(0, max(length, length * 3 - 100, 7))\nreturn 2\n",
        "MBPF311", "_ = hits.update(0, max(length, length * 3 - 100, 7))",
        ("before it is set",), "max(max(a, b), c)",
    ),
    "large-stack-array": (
        "from std.collections import Array\n" + HITS,
        "var length = packet_len(XdpCtx.from_ctx(ctx))\n"
        "var table = Array[UInt64, 80](uninitialized=True)\n"
        "var cells = table.unsafe_ptr()\n"
        "for i in range(80):\n"
        "    cells[unsafe_offset=i] = length + UInt64(i)\n"
        "_ = hits.update(0, cells[unsafe_offset=Int(length & 63)])\n"
        "return 2\n",
        "MBPF310", "", ("640 bytes", "512"), "map",
    ),
    "old-map-handle": (
        "from mojobpf.helpers import bpf_map_lookup\n" + HITS,
        "if bpf_map_lookup(MapHandle.load().addr, key_slot()).is_null():\n"
        "    return 1\n" + COUNT,
        "MBPF337", "if bpf_map_lookup(MapHandle.load().addr, key_slot())",
        ("MapHandle",), "ArrayMap",
    ),
    "old-ring-buffer": (
        "from mojobpf.events import RingbufHandle, bpf_ringbuf_output,"
        " event_slot\n" + HITS,
        "_ = bpf_ringbuf_output(RingbufHandle.load(4096).addr, event_slot(),"
        " 32, 0)\n" + COUNT,
        "MBPF337", "_ = bpf_ringbuf_output(RingbufHandle.load(4096).addr",
        ("uses the maps of the manifest",), "source",
    ),
}


def check_refusal(tmp_path, source, code, line, words, remedy,
                  stage="adapter.audit", **options):
    diagnostic = refused(tmp_path, source, **options)
    assert diagnostic.code == code, diagnostic
    assert diagnostic.stage == stage, diagnostic
    path, number, excerpt = diagnostic.location.split(":", 2)
    assert path == str(tmp_path / "project" / "prog.mojo"), diagnostic
    assert source.splitlines()[int(number) - 1] == excerpt[1:], diagnostic
    assert line in excerpt, diagnostic
    for word in words:
        assert word in diagnostic.explanation, diagnostic
    assert remedy in diagnostic.remedy, diagnostic


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_refused_program_names_code_line_and_remedy(tmp_path, case):
    declarations, body, code, line, words, remedy = REFUSED[case]
    check_refusal(
        tmp_path, program(declarations, body), code, line, words, remedy
    )


def test_minimum_of_a_negative_number_compared_in_a_loop(tmp_path):
    # As near as Mojo comes to a fault in llc 22.1.8 that is described in
    # compiler/tests/test_general_lowering.py::test_minimum_compared_in_a_loop.
    path = built(tmp_path, program(HITS, GUARD.format(need=34) + """\
var low = min(Int(load_u8(data, 0)) - 128, 8)
var high = max(Int(load_u8(data, 1)) - 128, 0)
var count: UInt64 = 0
for i in range(60):
    if UInt64(low) <= UInt64(i):
        count += 1
    if UInt64(high) > UInt64(i):
        count += 100
_ = hits.update(1, count)
return 2
"""))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        low = min(packet[0] - 128, 8) & (1 << 64) - 1
        high = max(packet[1] - 128, 0)
        state["hits"][1] = sum(
            (low <= i) + 100 * (high > i) for i in range(60)
        )
        return PASS

    compare(path, model, ("hits",))


# --- kernel addresses ---------------------------------------------------

FRAME = "var f = XdpCtx.from_ctx(ctx)\n"
PUT = """
@no_inline
def put(p: MutPointer[UInt64, MutAnyOrigin], v: UInt64):
    p[] = v
"""
SLOT = "MutPointer[UInt64, MutAnyOrigin](to=h[])"
# name: (declarations, body, the author's line)
VOID_FUNCTIONS = {
    "address-to-map": (
        HITS + "\n\n" + PUT,
        FRAME + "var h = hits.lookup(0)\nif h:\n"
        "    put(%s, UInt64(f.data))\nreturn 2\n" % SLOT,
        "p[] = v",
    ),
    "address-to-packet": (
        HITS + "\n\n" + PUT.replace("p[] = v", """\
if v != 0:
        p[] = v"""),
        COUNT.replace("return 2\n", "") + GUARD.format(need=16)
        + "put(data.unsafe_bitcast[UInt64](), UInt64(frame.data))\n"
        "return 2\n",
        "p[] = v",
    ),
    "context": (
        HITS + "\n\n" + """
@no_inline
def put(
    p: MutPointer[UInt64, MutAnyOrigin], c: MutPointer[UInt8, MutAnyOrigin]
):
    p[] = UInt64(c.unsafe_bitcast[UInt32]()[])
""",
        "var h = hits.lookup(0)\nif h:\n    put(%s, ctx)\nreturn 2\n" % SLOT,
        "p[] = UInt64(c.unsafe_bitcast[UInt32]()[])",
    ),
}


@pytest.mark.parametrize("case", sorted(VOID_FUNCTIONS))
def test_void_functions_may_not_store_an_address(tmp_path, case):
    declarations, body, line = VOID_FUNCTIONS[case]
    check_refusal(
        tmp_path, program(declarations, body), "MBPF316", line,
        ("kernel address",), "length", profile="linux-bpfel-v3-subprog",
    )


def test_void_function_may_store_a_number(tmp_path):
    built(tmp_path, program(
        HITS + "\n\n" + PUT,
        FRAME + "var h = hits.lookup(0)\nif h:\n"
        "    put(%s, packet_len(f))\nreturn 2\n" % SLOT,
    ), profile="linux-bpfel-v3-subprog")


CONTEXT_READERS = """
@no_inline
def count(p: MutPointer[UInt64, MutAnyOrigin], c: MutPointer[UInt8, MutAnyOrigin]):
    p[] += packet_len(XdpCtx.from_ctx(c))


@no_inline
def length(c: MutPointer[UInt8, MutAnyOrigin]) -> UInt64:
    return packet_len(XdpCtx.from_ctx(c))
"""


@pytest.mark.parametrize("body", [
    "var h = hits.lookup(0)\nif h:\n    count(%s, ctx)\n" % SLOT,
    "_ = hits.update(0, length(ctx))\n",
    "var n = length(ctx)\n_ = hits.update(0, n)\n"
    "_ = hits.update(1, length(ctx) + n)\n",
], ids=["stored", "returned", "called-twice"])
def test_function_that_is_not_inlined_reads_the_context(tmp_path, body):
    built(
        tmp_path,
        program(HITS + "\n\n" + CONTEXT_READERS, body + "return 2\n"),
        profile="linux-bpfel-v3-subprog",
    )


def test_context_field_of_a_parameter_that_is_not_always_ctx(tmp_path):
    source = program(
        HITS + "\n\n" + CONTEXT_READERS,
        GUARD.format(need=20) + "var n = length(ctx) + length(data)\n"
        "_ = hits.update(0, n)\nreturn 2\n",
    )
    check_refusal(
        tmp_path, source, "MBPF316", "_ = hits.update(0, n)",
        ("context field", "every call"),
        "read the field in the entry and pass the number",
        profile="linux-bpfel-v3-subprog",
    )


@pytest.mark.parametrize("statement", [
    "_ = hits.update(0, UInt64(f.data) - UInt64(UInt16(f.data)))",
    "_ = hits.update(0, UInt64(f.data) - UInt64(UInt8(f.data)))",
    "_ = hits.update(0, UInt64(f.data) - UInt64(UInt16(f.data + 14)))",
    "return Int32(f.data - UInt32(UInt8(f.data + 1)))",
    "_ = hits.update(0, UInt64(f.data) - UInt64(UInt32(f.data + 14)))",
    "_ = hits.update(0, UInt64(f.data)"
    " - UInt64(Int64(Int16(f.data))))",
    "_ = hits.update(0, UInt64(ctx[unsafe_offset=1]"
    " - ctx[unsafe_offset=0]))",
    "_ = hits.update(0, ctx.unsafe_bitcast[UInt64]()[] - UInt64(f.data))",
], ids=["low-16", "low-8", "low-16-of-offset", "returned", "low-32",
        "sign-extended", "context-bytes", "context-both-words"])
def test_part_of_an_address_is_not_a_packet_pointer(tmp_path, statement):
    count = "" if "hits" in statement else "_ = hits.update(1, 1)\n"
    check_refusal(
        tmp_path, program(HITS, FRAME + count + statement + "\nreturn 2\n"),
        "MBPF316", statement, ("kernel address",), "length",
    )


def test_every_way_to_write_a_length_builds(tmp_path):
    path = built(tmp_path, program(
        'comptime out = ArrayMap["out", UInt64, 8]',
        FRAME + """\
_ = out.update(0, packet_len(f))
_ = out.update(1, UInt64(f.data_end) - UInt64(f.data))
_ = out.update(2, UInt64(f.data_end - f.data))
_ = out.update(3, UInt64(UInt16(f.data_end - f.data)))
_ = out.update(4, UInt64(f.data_end) - (UInt64(f.data) + 14))
_ = out.update(5, UInt64(UInt32(UInt64(f.data_end) - UInt64(f.data))))
return Int32(f.data_end - f.data)
""",
    ))

    def model(state, packet):
        size = len(packet)
        state["out"].update({
            0: size, 1: size, 2: size, 3: size, 4: size - 14 & M64, 5: size,
        })
        return size

    compare(path, model, ("out",))


@pytest.mark.parametrize("program_type,section", [
    ("socket", "socket"), ("tc", "classifier"),
])
def test_the_socket_pointer_is_an_address(tmp_path, program_type, section):
    statement = (
        "_ = hits.update(0, ctx.unsafe_bitcast[UInt64]()[unsafe_offset=21])"
    )
    check_refusal(
        tmp_path, program(HITS, statement + "\nreturn 0\n"), "MBPF316",
        statement, ("kernel address",), "length",
        profile="linux-bpfel-v3-net", program_type=program_type,
        section=section,
    )


def test_numbers_of_a_socket_context_may_be_stored(tmp_path):
    path = built(
        tmp_path,
        program(HITS, "_ = hits.update(0, UInt64("
                "ctx.unsafe_bitcast[UInt32]()[unsafe_offset=0]))\n"
                "return 0\n"),
        profile="linux-bpfel-v3-net", program_type="socket",
        section="socket",
    )
    machine = Machine(path, section="socket")
    machine.run(context=(1234).to_bytes(4, "little") + bytes(188))
    assert machine.nonzero("hits") == {0: 1234}


# Fill two words and put some of them into the packet. "beside" is another
# variable, which must not reach the packet and must not change.
COPY = HITS + """
from mojobpf.helpers import bpf_skb_load_bytes, bpf_skb_store_bytes
"""
COPY_BODY = """\
var length = (ctx.unsafe_bitcast[UInt32]())[unsafe_offset=0]
var beside = Array[UInt32, 2](fill=0xAAAAAAAA)
var words = Array[UInt32, 2](fill=0)
var first = beside.unsafe_ptr().unsafe_origin_cast[MutAnyOrigin]()
var at = words.unsafe_ptr().unsafe_origin_cast[MutAnyOrigin]()
_ = bpf_skb_load_bytes(ctx, 4, first, 8)
_ = bpf_skb_load_bytes(ctx, 12, at, 8)
var wrong = bpf_skb_store_bytes(ctx, 0, {pointer}, {length}, 0)
_ = hits.update(0, UInt64(first[unsafe_offset=0]))
return Int32(wrong)
"""
NET = dict(profile="linux-bpfel-v3-net", program_type="tc",
           section="classifier")


@pytest.mark.parametrize("pointer, length, begin, size", [
    ("at", "8", 12, lambda n: 8),
    ("at.unsafe_offset(1)", "4", 16, lambda n: 4),
    ("at", "Int32(max(min(length, 8), 1))", 12,
     lambda n: max(min(n, 8), 1)),
    ("at", "max(min(Int32(length), 8), 1)", 12,
     lambda n: 1 if n > 0x7FFFFFFF else max(min(n, 8), 1)),
    ("at", "Int32((length & 7) + 1)", 12, lambda n: (n & 7) + 1),
    ("at.unsafe_offset(Int(length & 1))", "4",
     None, lambda n: 4),
], ids=["whole", "second", "minimum", "signed", "mask", "index"])
def test_part_of_a_local_array_as_helper_memory(
        tmp_path, pointer, length, begin, size):
    path = built(
        tmp_path,
        program(COPY, COPY_BODY.format(pointer=pointer, length=length)),
        runs=False, **NET)
    for number in (0, 1, 4, 7, 8, 9, 200, 0xFFFFFFFF):
        machine = Machine(path, section="classifier")
        packet = bytes(range(100, 164))
        context = number.to_bytes(4, "little") + bytes(188)
        assert machine.run(packet, context) == 0
        start = 12 + 4 * (number & 1) if begin is None else begin
        count = size(number)
        expected = packet[start:start + count] + packet[count:]
        assert bytes(machine.now.packet) == expected, number
        assert machine.read_map("hits") == {
            0: int.from_bytes(packet[4:8], "little"),
            **{key: 0 for key in range(1, 4)},
        }


@pytest.mark.parametrize("loop, count", [
    ("for i in range(4):\n    {copy}", 4),
    ("for i in range(10):\n    if i >= 3:\n        break\n    {copy}", 3),
    ("for i in range(4):\n    if length == 0 or length > 4:\n"
     "        return 9\n    {copy}", 4),
    ("for i in range(4):\n    if length != 0:\n"
     "        {copy}", 4),
], ids=["range", "break", "test-in-the-loop", "not-equal"])
def test_the_parts_of_a_local_array(tmp_path, loop, count):
    """Copy the packet's first parts over the ones after byte 32."""
    length = "4"
    if "length" in loop:
        length = "Int32(min(length, 4))" if "!=" in loop else "Int32(length)"
    copy = ("_ = bpf_skb_load_bytes(ctx, Int32(i * 4), "
            f"at.unsafe_offset(i), {length})")
    body = """\
var length = (ctx.unsafe_bitcast[UInt32]())[unsafe_offset=0]
var parts = Array[UInt32, 4](fill=0)
var at = parts.unsafe_ptr().unsafe_origin_cast[MutAnyOrigin]()
""" + loop.format(copy=copy) + """
_ = hits.update(0, 1)
return Int32(bpf_skb_store_bytes(ctx, 32, at, 16, 0))
"""
    path = built(tmp_path, program(COPY, body), runs=False, **NET)
    machine = Machine(path, section="classifier")
    packet = bytes(range(100, 164))
    assert machine.run(packet, (4).to_bytes(4, "little") + bytes(188)) == 0
    assert bytes(machine.now.packet) == (
        packet[:32] + packet[:4 * count] + bytes(16 - 4 * count)
        + packet[48:])


@pytest.mark.parametrize("helper", ["store", "load"])
@pytest.mark.parametrize("pointer, length, word", [
    ("at", "16", "16 bytes at byte 0 of a local variable of 8 bytes"),
    ("at.unsafe_offset(1)", "8", "8 bytes at byte 4"),
    ("at", "Int32(length)", "length is not limited"),
    ("at", "min(Int32(length), 8)", "length can be negative"),
    ("at", "Int32(min(length, 8))", "length can be 0"),
    ("at.unsafe_offset(Int(length))", "4", "position in it is not limited"),
], ids=["longer", "past-the-end", "any-length", "signed", "empty",
        "any-index"])
def test_helper_memory_past_a_local_array(
        tmp_path, helper, pointer, length, word):
    call = "var wrong = bpf_skb_store_bytes(ctx, 0, "
    body = COPY_BODY.format(pointer=pointer, length=length)
    if helper == "load":
        body = body.replace(call, "var wrong = bpf_skb_load_bytes(ctx, 0, ")
        body = body.replace(f"{length}, 0)", f"{length})")
        call = "var wrong = bpf_skb_load_bytes(ctx, 0, "
    check_refusal(tmp_path, program(COPY, body), "MBPF314", call, (word,),
                  "", **NET)


def test_the_tracepoint_register_pointer_is_an_address(tmp_path):
    # The kernel keeps a pointer in the record's first eight bytes.
    statement = "_ = hits.update(0, ctx.unsafe_bitcast[UInt64]()[])"
    check_refusal(
        tmp_path, program(HITS, statement + "\nreturn 0\n"), "MBPF316",
        statement, ("kernel address",), "length",
        program_type="tracepoint", section=TRACEPOINT,
    )


def test_frame_past_512_bytes_after_spilling(tmp_path):
    # The array alone fits; only the backend knows what it spills.
    names = ["v%d" % i for i in range(20)]
    source = program(
        "from std.collections import Array\n" + HITS,
        GUARD.format(need=34)
        + "var table = Array[UInt64, 62](uninitialized=True)\n"
        + "var cells = table.unsafe_ptr()\n"
        + "for i in range(62):\n"
        + "    cells[unsafe_offset=i] = packet_len(frame) + UInt64(i)\n"
        + "".join(
            "var %s = UInt64(load_u8(data, %d))\n" % (name, i)
            for i, name in enumerate(names)
        )
        + "_ = hits.update(0, cells[unsafe_offset=Int(v0 & 31)])\n"
        + "_ = hits.update(1, " + " ^ ".join(
            "(%s * %d)" % (name, 2 * i + 3) for i, name in enumerate(names)
        ) + ")\nreturn 2\n",
    )
    diagnostic = refused(tmp_path, source)
    assert diagnostic.code == "MBPF310", diagnostic
    assert "512" in diagnostic.explanation, diagnostic
    assert "def program(" in diagnostic.location, diagnostic
    assert "map" in diagnostic.remedy, diagnostic


def test_entry_must_be_exported(tmp_path):
    diagnostic = refused(tmp_path, program(HITS, COUNT), entry="missing")
    assert diagnostic.code == "MBPF302", diagnostic
    assert "'missing'" in diagnostic.explanation, diagnostic
    assert "'program'" in diagnostic.explanation, diagnostic
    assert "def program(" in diagnostic.location, diagnostic


def add_program(entry):
    """A second manifest program, passed on through the maps' text."""
    return (f'[[programs]]\nsource = "second.mojo"\nentry = "{entry}"\n'
            'program_type = "xdp"\nsection = "xdp"\n')


SECOND = program('comptime other = ArrayMap["other", UInt32, 9]',
                 "_ = other.update(0, 1)\nreturn 2\n", entry="second")


def test_two_programs_with_their_own_maps(tmp_path):
    result = build(
        tmp_path, program(HITS, COUNT),
        maps=add_program("second") + map_table("hits"),
        modules={"second.mojo": SECOND},
    )
    assert result.success, result.diagnostics
    for entry, expected in (
        ("program", {"hits": (2, 4, 8, 4)}),
        ("second", {"other": (2, 4, 4, 9)}),
    ):
        path = tmp_path / "out" / f"general.{entry}.bpf.o"
        assert facts(path) == expected


def test_second_program_with_another_entry_name(tmp_path):
    diagnostic = refused(
        tmp_path, program(HITS, COUNT), maps=add_program("typo"),
        modules={"second.mojo": SECOND},
    )
    assert diagnostic.code == "MBPF302", diagnostic
    assert "'typo'" in diagnostic.explanation, diagnostic
    assert "second.mojo:" in diagnostic.location, diagnostic
    assert "def second(" in diagnostic.location, diagnostic


def test_second_exported_function(tmp_path):
    source = program(HITS, COUNT) + "\n\n" + SIGNATURE.format(
        entry="other") + "    return 2\n"
    diagnostic = refused(tmp_path, source)
    assert diagnostic.code == "MBPF302", diagnostic
    assert "'other'" in diagnostic.explanation, diagnostic
    assert "def other(" in diagnostic.location, diagnostic


@pytest.mark.parametrize("table,words", [
    (map_table("hits", entries=8), ("max_entries", "8", "4")),
    (map_table("hits", kind="hash"), ("map_type", "hash", "array")),
    (map_table("hits", value="u32"), ("value", "4", "8")),
    (map_table("other"), ("'other'", "never uses")),
], ids=["entries", "kind", "value", "unused"])
def test_map_table_must_match_the_source(tmp_path, table, words):
    diagnostic = refused(tmp_path, program(HITS, COUNT), maps=table)
    assert diagnostic.code == "MBPF216", diagnostic
    for word in words:
        assert word in diagnostic.explanation, diagnostic
    assert "mojobpf.toml" in diagnostic.location, diagnostic
    assert "[[maps]]" in diagnostic.remedy, diagnostic


def test_one_map_with_an_integer_key_and_a_struct_key(tmp_path):
    # Mojo refuses this itself, with a place in its own library.
    diagnostic = refused(tmp_path, program("""\
@fieldwise_init
struct Port(TrivialRegisterPassable):
    var number: UInt32


comptime a = HashMap["m", UInt32, UInt64, 4]
comptime b = HashMap["m", Port, UInt64, 4]
""", "_ = a.delete(1)\n_ = b.delete(Port(1))\nreturn 2\n"))
    assert diagnostic.stage == "build.frontend", diagnostic
    assert "declare each map once" in diagnostic.remedy, diagnostic


@pytest.mark.parametrize("handle,kind,number", [
    ("HashHandle", "hash", 1), ("LruHandle", "lru_hash", 9),
    ("PercpuHashHandle", "percpu_hash", 5),
])
def test_every_kind_of_handle_under_the_base_profile(
        tmp_path, handle, kind, number):
    path = built(tmp_path, program(
        "from mojobpf.helpers import bpf_map_lookup\n"
        "from mojobpf.maps import %s, key_slot" % handle,
        "if bpf_map_lookup(%s.load().addr, key_slot()).is_null():\n"
        "    return 1\nreturn 2\n" % handle,
    ), maps=map_table("mine", kind=kind, entries=300))
    assert facts(path) == {"mine": (number, 4, 8, 300)}


def test_an_unused_map_is_not_in_the_object(tmp_path):
    path = built(
        tmp_path, program(HITS, "return 2\n", entry="xdp_entry"),
        entry="xdp_entry")
    assert object_map_specs(str(path)) == ()


# --- slots of the 1.0 interface ------------------------------------------

SLOTS = """\
from mojobpf.helpers import bpf_map_update
from mojobpf.maps import MapHandle, key_slot, value_slot
"""
SEND = "_ = bpf_map_update(MapHandle.load().addr, key_slot(), {}, 0)\nreturn 2\n"
FILL = """
@no_inline
def fill(v: MutPointer[UInt64, MutAnyOrigin], n: UInt64):
    {}
"""


@pytest.mark.parametrize("declarations, body, code, line, words", [
    (SLOTS, "value_slot()[] = 5\n" + SEND.format("value_slot()"),
     "MBPF307", "bpf_map_update", ("value_slot() is never written",)),
    (SLOTS + FILL.format("v[] = v.unsafe_offset(1)[]"),
     "var v = value_slot()\nv[] = 5\n"
     "fill(v, packet_len(XdpCtx.from_ctx(ctx)))\n" + SEND.format("v"),
     "MBPF302", "fill(v, ", ("a slot", "'fill'")),
    (SLOTS, "var k = key_slot()\nfor i in range(3):\n    k = key_slot()\n"
     "    k[] = UInt32(i)\nvar v = value_slot()\nv[] = 5\n"
     "_ = bpf_map_update(MapHandle.load().addr, k, v, 0)\nreturn 2\n",
     "MBPF318", "    k = key_slot()", ("kept after its round",)),
], ids=["another-slot", "past-a-slot", "after-the-loop"])
def test_misused_slots(tmp_path, declarations, body, code, line, words):
    check_refusal(
        tmp_path, program(declarations, body, entry="xdp_entry"), code, line,
        words, "", entry="xdp_entry", profile="linux-bpfel-v3-subprog",
        maps=map_table("mojobpf_map0"))


def test_a_value_slot_is_zero_in_each_round(tmp_path):
    path = built(tmp_path, program(SLOTS, """\
var n = packet_len(XdpCtx.from_ctx(ctx))
for i in range(4):
    var k = key_slot()
    k[] = UInt32(i)
    var v = value_slot()
    if (Int(n) >> i) & 1 == 1:
        v[] = 7
    _ = bpf_map_update(MapHandle.load().addr, k, v, 0)
return 2
""", entry="xdp_entry"), entry="xdp_entry", maps=map_table("mojobpf_map0"))
    machine = Machine(path)
    machine.run(bytes(5))
    assert machine.read_map("mojobpf_map0") == {0: 7, 1: 0, 2: 7, 3: 0}


@pytest.mark.parametrize("access", [
    "v[] = v.unsafe_offset(1)[]", "v.unsafe_offset(1)[] = n"])
def test_a_function_stays_inside_the_variable_it_gets(tmp_path, access):
    check_refusal(
        tmp_path, program(HITS + FILL.format(access), """\
var v = UInt64(5)
fill(MutPointer[UInt64, MutAnyOrigin](to=v), 3)
_ = hits.update(0, v)
return 2
"""), "MBPF314", "unsafe_offset(1)", ("local variable of 8 bytes",), "",
        profile="linux-bpfel-v3-subprog")


FIELDS = "from mojobpf.core import core_exists_task_scx, core_read_task_pid\n"


@pytest.mark.parametrize("body,count", [
    ("return core_exists_task_scx()\n", 1),
    ("var first = core_exists_task_scx()\n"
     "if first != 0 and packet_short(XdpCtx.from_ctx(ctx), 34):\n"
     "    return 1 + core_exists_task_scx()\nreturn 2\n", 2),
], ids=["one", "two"])
def test_relocated_fields_anywhere_in_a_program(tmp_path, body, count):
    path = built(tmp_path, program(FIELDS, body), core=True,
                 profile="linux-bpfel-v3-core", runs=False)
    report = verify_object(
        str(path), "linux-bpfel-v3-core",
        "Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception")
    assert report.ok, report
    assert ".BTF.ext holds %d CO-RE relocations" % count in " ".join(
        item.explanation for item in report.observations)


def test_relocated_field_of_a_map_declared_in_the_source(tmp_path):
    path = built(tmp_path, program("""
from mojobpf.maps import FixedArray
from mojobpf.core import core_read_task_pid
comptime tasks = ArrayMap["tasks", FixedArray[UInt64, 1024], 1]
""", """\
var task = tasks.lookup(0)
if task:
    return Int32(core_read_task_pid(task) & 1)
return 2
"""), core=True, profile="linux-bpfel-v3-core", runs=False)
    assert len(read_relocations(path.read_bytes())["relocations"]) == 1


def test_mentioned_maps_and_a_free_entry_name(tmp_path):
    # Importing the new names, or mentioning them, declares nothing.
    path = built(
        tmp_path, program('# Not a map: ArrayMap["hits", UInt64, 4]',
                          "return 2\n", entry="anything"),
        entry="anything",
    )
    assert facts(path) == {}
