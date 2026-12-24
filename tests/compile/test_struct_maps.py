# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Maps with struct keys and values, and atomic adds, from Mojo source.

Works like ``test_general_programs.py``, whose helpers it uses: accepted
programs are built with the real driver, run in the userspace
interpreter and compared with a model; refused programs are checked for
the code, the author's own source line and a remedy.

Requires the working Mojo compiler, ``mojobpf-lower`` and LLVM ``llc``.
"""

import random
import struct

import pytest

from test_general_programs import (
    DROP, GUARD, HITS, M64, PASS, PRELUDE, ROOT, bump, built, check_refusal,
    compare, facts, program,
)
from bpf_interp import Machine

FLOW = """
from std.utils import StaticTuple
from mojobpf.maps import BPF_NOEXIST, FixedArray, atomic_add
from mojobpf.packet import load_u32_le


@fieldwise_init
struct Flow(TrivialRegisterPassable):
    var source: UInt32
    var destination: UInt32
    var source_port: UInt16
    var destination_port: UInt16
    var protocol: UInt32


@fieldwise_init
struct Stats(TrivialRegisterPassable):
    var packets: UInt64
    var bytes: UInt64


@inline(.always)
def flow_of(data: MutPointer[UInt8, MutAnyOrigin]) -> Flow:
    return Flow(
        UInt32(load_u8(data, 0) & 1), UInt32(load_u8(data, 1) & 1) << 24,
        UInt16(load_u8(data, 2) & 1) << 8, 0xFFFF,
        UInt32(load_u8(data, 23)),
    )
"""


def number(layout, *fields):
    """The bytes of a struct, as the interpreter reports them."""
    return int.from_bytes(struct.pack("<" + layout, *fields), "little")


def flow_of(packet):
    return number(
        "IIHHI", packet[0] & 1, (packet[1] & 1) << 24, (packet[2] & 1) << 8,
        0xFFFF, packet[23],
    )


# --- keys and values ----------------------------------------------------

COUNT_FLOW = GUARD.format(need=34) + """\
var flow = flow_of(data)
var stats = flows.lookup(flow)
if not stats:
    _ = flows.update(flow, Stats(0, 0), BPF_NOEXIST)
    stats = flows.lookup(flow)
if not stats:
    return 3
atomic_add(stats[].packets, 1)
atomic_add(stats[].bytes, packet_len(frame))
return 2
"""


def flow_table(kind="HashMap", entries=256):
    return program(
        FLOW + '\ncomptime flows = %s["flows", Flow, Stats, %d]'
        % (kind, entries), COUNT_FLOW,
    )


def count_flow(state, packet):
    if len(packet) < 34:
        return DROP
    flow = flow_of(packet)
    count, total = divmod(state["flows"].get(flow, 0), 1 << 64)[::-1]
    state["flows"][flow] = number("QQ", count + 1, total + len(packet))
    return PASS


@pytest.mark.parametrize("kind,number_of_kind", [
    ("HashMap", 1), ("LruHashMap", 9), ("PercpuHashMap", 5),
])
def test_flow_table_with_struct_key_and_value(
        tmp_path, kind, number_of_kind):
    path = built(tmp_path, flow_table(kind))
    assert facts(path) == {"flows": (number_of_kind, 16, 16, 256)}
    machine = compare(path, count_flow, ("flows",))
    assert len(machine.nonzero("flows")) > 20


def test_documented_flow_counter(tmp_path):
    text = (ROOT / "docs" / "sdk.md").read_text()
    section = text.split("### Struct keys and values", 1)[1]
    source = section.split("```mojo\n", 1)[1].split("```", 1)[0]
    source = PRELUDE.splitlines()[0] + "\n" + source
    path = built(tmp_path, source, entry="count_flows")

    def model(state, packet):
        if len(packet) >= 38:
            key = int.from_bytes(
                packet[26:38] + packet[23:24], "little"
            )
            total = state["flows"].get(key, 0)
            state["flows"][key] = total + 1 + (len(packet) << 64)
        return PASS

    compare(path, model, ("flows",))


def test_flow_table_that_is_full(tmp_path):
    path = built(tmp_path, flow_table(entries=8))

    def model(state, packet):
        if len(packet) >= 34 and len(state["flows"]) == 8 and (
            flow_of(packet) not in state["flows"]
        ):
            return 3
        return count_flow(state, packet)

    compare(path, model, ("flows",))


@pytest.mark.parametrize("declaration,kind", [
    ('ArrayMap["stats", Stats, 4]', 2),
    ('PercpuArrayMap["stats", Stats, 4]', 6),
])
def test_struct_value_changed_in_place_and_by_update(
        tmp_path, declaration, kind):
    path = built(tmp_path, program(
        FLOW + "\ncomptime stats = " + declaration,
        GUARD.format(need=34) + """\
var slot = UInt32(load_u8(data, 0) & 3)
var length = packet_len(frame)
var found = stats.lookup(slot)
if not found:
    return 1
if slot == 0:
    found[].packets += 1
    found[].bytes += length
elif slot == 1:
    found[] = Stats(found[].bytes, length)
elif slot == 2:
    var old = found[]
    _ = stats.update(slot, Stats(old.packets + 2, old.bytes ^ length))
else:
    var next = found[]
    next.bytes += next.packets + 1
    next.packets = length
    found[] = next
return 2
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        slot, size = packet[0] & 3, len(packet)
        old = state["stats"].get(slot, 0)
        count, total = old & M64, old >> 64
        state["stats"][slot] = number("QQ", *(
            (count + 1, total + size), (total, size),
            (count + 2, total ^ size), (size, total + count + 1),
        )[slot])
        return PASS

    assert facts(path) == {"stats": (kind, 4, 16, 4)}
    compare(path, model, ("stats",))


def test_delete_by_struct_key_and_a_key_live_across_calls(tmp_path):
    path = built(tmp_path, program(
        FLOW + '\ncomptime open = HashMap["open", Flow, UInt32, 512]',
        GUARD.format(need=34) + """\
var flow = flow_of(data)
var status = Int64(0)
var count = open.lookup(flow)
if not count:
    status = open.update(flow, 1)
elif count[] == 3:
    status = open.delete(flow)
    if open.lookup(flow) or open.delete(flow) == 0:
        return 9
else:
    count[] += 1
if status != 0:
    return 8
return Int32(flow.source + flow.protocol * 2)
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        flow = flow_of(packet)
        if state["open"].get(flow) == 3:
            del state["open"][flow]
        else:
            bump(state["open"], flow)
        return (packet[0] & 1) + packet[23] * 2

    assert facts(path) == {"open": (1, 16, 4, 512)}
    compare(path, model, ("open",))


def test_two_maps_with_different_struct_keys(tmp_path):
    # Both keys exist before either call, and each map gets its own.
    path = built(tmp_path, program(
        FLOW + """

@fieldwise_init
struct Port(TrivialRegisterPassable):
    var number: UInt16
    var protocol: UInt8
    var direction: Int8


comptime flows = HashMap["flows", Flow, UInt64, 512]
comptime ports = LruHashMap["ports", Port, Stats, 512]
""",
        GUARD.format(need=34) + """\
var flow = flow_of(data)
var port = Port(UInt16(load_u8(data, 5) & 3) << 7, load_u8(data, 23), -2)
var size = packet_len(frame)
_ = ports.update(port, Stats(size, size * 3))
_ = flows.update(flow, size)
port.direction = 1
_ = ports.update(port, Stats(7, 8))
var again = ports.lookup(Port(port.number, port.protocol, -2))
if again:
    return Int32(again[].bytes)
return 0
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        size, port = len(packet), (packet[5] & 3) << 7
        state["flows"][flow_of(packet)] = size
        state["ports"][number("HBb", port, packet[23], -2)] = number(
            "QQ", size, size * 3
        )
        state["ports"][number("HBb", port, packet[23], 1)] = number(
            "QQ", 7, 8
        )
        return size * 3

    assert facts(path) == {
        "flows": (1, 16, 8, 512), "ports": (9, 4, 16, 512),
    }
    compare(path, model, ("flows", "ports"))


def test_nested_structs_and_address_arrays(tmp_path):
    # IPv6 addresses as bytes and as words, inside nested structs.
    path = built(tmp_path, program(
        FLOW + """

@fieldwise_init
struct Ends(TrivialRegisterPassable):
    var source: StaticTuple[UInt8, 16]
    var destination: StaticTuple[UInt32, 4]


@fieldwise_init
struct Flow6(TrivialRegisterPassable):
    var ends: Ends
    var ports: Port2
    var protocol: UInt32


@fieldwise_init
struct Port2(TrivialRegisterPassable):
    var source: UInt16
    var destination: UInt16


@fieldwise_init
struct Last(TrivialRegisterPassable):
    var stats: Stats
    var head: StaticTuple[UInt8, 8]


comptime flows = HashMap["flows6", Flow6, Last, 512]
""",
        GUARD.format(need=34) + """\
var source = StaticTuple[UInt8, 16](fill=0)
comptime for i in range(16):
    source[i] = load_u8(data, i) & 1 if i < 3 else UInt8(i)
var destination = StaticTuple[UInt32, 4](fill=0x20010DB8)
destination[3] = UInt32(load_u8(data, 23))
var flow = Flow6(Ends(source, destination), Port2(1, 2), 58)
var found = flows.lookup(flow)
if found:
    found[].stats.packets += 1
    atomic_add(found[].stats.bytes, packet_len(frame))
    found[].head[7] = load_u8(data, 9)
    return Int32(flow.ends.destination[3])
var head = StaticTuple[UInt8, 8](fill=5)
head[0] = load_u8(data, 9)
return Int32(flows.update(flow, Last(Stats(1, packet_len(frame)), head)))
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        key = number(
            "16s4IHHI", bytes(b & 1 for b in packet[:3])
            + bytes(range(3, 16)), *[0x20010DB8] * 3, packet[23], 1, 2, 58,
        )
        old = state["flows6"].get(key)
        if old is None:
            state["flows6"][key] = number(
                "QQ8B", 1, len(packet), packet[9], *[5] * 7
            )
            return 0
        count, total, *head = struct.unpack(
            "<QQ8B", old.to_bytes(24, "little")
        )
        head[7] = packet[9]
        state["flows6"][key] = number(
            "QQ8B", count + 1, total + len(packet), *head
        )
        return packet[23]

    assert facts(path) == {"flows6": (1, 40, 24, 512)}
    compare(path, model, ("flows6",))


def test_many_operations_on_a_large_key(tmp_path):
    # 15 copies of 40 bytes would not fit 512 bytes. They share one place.
    path = built(tmp_path, program(
        FLOW + """

@fieldwise_init
struct Flow6(TrivialRegisterPassable):
    var source: StaticTuple[UInt32, 4]
    var destination: StaticTuple[UInt32, 4]
    var ports: UInt32
    var protocol: UInt32


comptime flows = HashMap["flows", Flow6, UInt64, 4096]
""",
        GUARD.format(need=34) + """\
var source = StaticTuple[UInt32, 4](
    load_u32_le(data, 0), load_u32_le(data, 4), 0, 1
)
var destination = StaticTuple[UInt32, 4](fill=load_u32_le(data, 8))
var flow = Flow6(source, destination, 0, UInt32(load_u8(data, 23)))
"""
        + "".join(
            "flow.ports = %d\n_ = flows.update(flow, packet_len(frame))\n"
            % port for port in range(12)
        )
        + """\
_ = flows.delete(flow)
flow.ports = 3
_ = flows.delete(flow)
flow.ports = 5
var found = flows.lookup(flow)
if found:
    found[] += 1
return 2
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        for port in range(12):
            key = number(
                "8s2I16sII", packet[:8], 0, 1, packet[8:12] * 4, port,
                packet[23],
            )
            if port not in (3, 11):
                state["flows"][key] = len(packet) + (port == 5)
        return PASS

    assert facts(path) == {"flows": (1, 40, 8, 4096)}
    compare(path, model, ("flows",), count=200)


def test_struct_key_built_and_chosen_in_helpers(tmp_path):
    path = built(tmp_path, program(
        FLOW + """

@inline(.always)
def choose(data: MutPointer[UInt8, MutAnyOrigin]) -> Flow:
    var flow = flow_of(data)
    if load_u8(data, 3) & 1:
        return Flow(flow.destination, flow.source, 1, 2, 3)
    return flow


comptime flows = HashMap["flows", Flow, UInt64, 512]
""",
        GUARD.format(need=34) + """\
var flow = choose(data)
var other = flow if load_u8(data, 4) & 1 else Flow(9, 9, 9, 9, 9)
_ = flows.update(other, packet_len(frame))
return 2
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        key = flow_of(packet)
        if packet[3] & 1:
            key = number(
                "IIHHI", (packet[1] & 1) << 24, packet[0] & 1, 1, 2, 3
            )
        if not packet[4] & 1:
            key = number("IIHHI", 9, 9, 9, 9, 9)
        state["flows"][key] = len(packet)
        return PASS

    compare(path, model, ("flows",))


# In the first round the divisor is zero, and some shift counts reach the
# width of the value.
ROUND = """\
    var share = size / UInt64(i)
    var part = UInt32(load_u8(data, i))
    var flow = Flow(
        UInt32(i), UInt32(size) / (part & 3), UInt16(part % 5), 7,
        UInt32(size) << (part & 63),
    )
"""


def round_of(packet, i):
    size, part = len(packet), packet[i]
    return number(
        "IIHHI", i, size // (part & 3) if part & 3 else 0, part % 5, 7,
        size << (part & 31) & 0xFFFFFFFF,
    ), size // i if i else 0


def updates(machine):
    """How many calls of the update helper the program contains."""
    return sum(
        op == 0x85 and helper == 2 for op, _, _, helper in machine.code
    )


def test_struct_operations_in_an_unrolled_loop(tmp_path):
    path = built(tmp_path, program(
        FLOW + '\ncomptime flows = HashMap["flows", Flow, Stats, 4096]',
        GUARD.format(need=34) + "var size = packet_len(frame)\n"
        "for i in range(3):\n" + ROUND
        + "    _ = flows.update(flow, Stats(1, share))\nreturn 2\n",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        for i in range(3):
            key, share = round_of(packet, i)
            state["flows"][key] = number("QQ", 1, share)
        return PASS

    assert updates(compare(path, model, ("flows",))) == 3


def test_struct_operations_in_a_loop_that_stays(tmp_path):
    path = built(tmp_path, program(
        FLOW + '\ncomptime flows = HashMap["flows", Flow, Stats, 4096]',
        GUARD.format(need=34) + "var size = packet_len(frame)\n"
        "for i in range(12):\n" + ROUND + """\
    var stats = flows.lookup(flow)
    if stats:
        atomic_add(stats[].packets, 1)
        stats[].bytes += share
    else:
        _ = flows.update(flow, Stats(1, share), BPF_NOEXIST)
    if load_u8(data, 4) & 7 == 0:
        _ = flows.delete(flow)
return 2
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        flows = state["flows"]
        for i in range(12):
            key, share = round_of(packet, i)
            flows[key] = flows.get(key, 0) + 1 + (share << 64)
            if packet[4] & 7 == 0:
                del flows[key]
        return PASS

    assert updates(compare(path, model, ("flows",))) == 1


def test_large_struct_value_stays_in_the_map(tmp_path):
    # A value that would not fit the stack, used through lookup only.
    path = built(tmp_path, program(
        FLOW + """

@fieldwise_init
struct Table(TrivialRegisterPassable):
    var total: UInt64
    var cells: StaticTuple[UInt64, 256]


comptime table = ArrayMap["table", Table, 1]
""",
        GUARD.format(need=34) + """\
var found = table.lookup(0)
if not found:
    return 1
var cells = Pointer(to=found[].cells).unsafe_bitcast[UInt64]()
atomic_add(cells[unsafe_offset=Int(load_u8(data, 23))], 1)
found[].total += 1
return 2
""",
    ))
    machine = compare(path, lambda state, packet: (
        PASS if len(packet) >= 34 else DROP
    ), ())
    cells = struct.unpack(
        "<257Q", machine.read_map("table")[0].to_bytes(2056, "little")
    )
    assert cells[0] == sum(cells[1:]) > 100


# --- arrays -------------------------------------------------------------

HISTOGRAM = """
from mojobpf.maps import FixedArray, atomic_add


@fieldwise_init
struct Sizes(TrivialRegisterPassable):
    var packets: UInt64
    var cells: FixedArray[%s, %d]


comptime sizes = ArrayMap["sizes", Sizes, 2]
"""


@pytest.mark.parametrize("element,letter,count", [
    ("UInt64", "Q", 1000), ("UInt32", "I", 16), ("UInt64", "Q", 4),
])
def test_histogram_in_a_struct_value(tmp_path, element, letter, count):
    # Far more elements than fit the stack: each line works in the map.
    path = built(tmp_path, program(
        HISTOGRAM % (element, count),
        GUARD.format(need=34) + f"""\
var value = sizes.lookup(1)
if not value:
    return 1
var i = Int(load_u8(data, 0) & {min(count, 256) - 1 if count != 1000 else 255})
value[].cells[i] += 1
atomic_add(value[].cells[i], 2)
atomic_add(value[].cells[3], 1)
value[].cells[2] = 9
value[].packets += 1
if value[].cells[i] > 50:
    return Int32(len(value[].cells))
return 2
""",
    ))
    mask = 255 if count == 1000 else count - 1
    cells, total = [0] * count, 0

    def model(state, packet):
        nonlocal total
        if len(packet) < 34:
            return DROP
        cells[packet[0] & mask] += 3
        cells[3] += 1
        cells[2] = 9
        total += 1
        return count if cells[packet[0] & mask] > 50 else PASS

    machine = compare(path, model, ())
    assert machine.read_map("sizes")[1] == number(
        "Q%d%s" % (count, letter), total, *cells
    )


@pytest.mark.parametrize("element,letter", [
    ("UInt8", "B"), ("UInt16", "H"), ("UInt32", "I"), ("UInt64", "Q"),
])
def test_array_as_value_key_and_local_variable(tmp_path, element, letter):
    # Eight elements each, so that a masked index fills whole registers.
    path = built(tmp_path, program(
        f"""
from mojobpf.maps import FixedArray

comptime Eight = FixedArray[{element}, 8]
comptime table = HashMap["table", Eight, Eight, 512]
""",
        GUARD.format(need=34) + f"""\
var i = Int(load_u8(data, 1) & 7)
var key = Eight(fill=0)
key[i] = {element}(load_u8(data, 0) & 3)
key[7] = 5
var found = table.lookup(key)
if found:
    found[][i] += 1
    return Int32(found[][i])
var first = Eight(fill=1)
first[i] += key[i]
_ = table.update(key, first)
return Int32(first[(i + 1) & 7])
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        i, key = packet[1] & 7, [0] * 8
        key[i] = packet[0] & 3
        key[7] = 5
        key = number("8" + letter, *key)
        old = state["table"].get(key)
        size = struct.calcsize("8" + letter)
        if old is None:
            cells = [1] * 8
            cells[i] += 5 if i == 7 else packet[0] & 3
            result = cells[(i + 1) & 7]
        else:
            cells = list(struct.unpack(
                "<8" + letter, old.to_bytes(size, "little")
            ))
            cells[i] += 1
            result = cells[i]
        state["table"][key] = number("8" + letter, *cells)
        return result

    compare(path, model, ("table",))


def test_array_of_structs_and_of_arrays(tmp_path):
    path = built(tmp_path, program(
        FLOW + """

@fieldwise_init
struct Table(TrivialRegisterPassable):
    var head: UInt64
    var rows: FixedArray[Stats, 200]
    var grid: FixedArray[FixedArray[UInt16, 4], 6]


comptime tables = ArrayMap["tables", Table, 1]
""",
        GUARD.format(need=34) + """\
var value = tables.lookup(0)
if not value:
    return 1
var i = Int(load_u8(data, 0) & 127)
value[].rows[i].packets += 1
atomic_add(value[].rows[i].bytes, packet_len(frame))
var row = value[].rows[i]
value[].rows[199] = row
value[].grid[i & 3][Int(load_u8(data, 1) & 3)] += 1
return Int32(row.packets)
""",
    ))
    rows, grid = [[0, 0] for _ in range(200)], [[0] * 4 for _ in range(6)]

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        i = packet[0] & 127
        rows[i][0] += 1
        rows[i][1] += len(packet)
        rows[199] = list(rows[i])
        grid[i & 3][packet[1] & 3] += 1
        return rows[i][0]

    machine = compare(path, model, ())
    assert machine.read_map("tables")[0] == number(
        "401Q24H", 0, *[n for row in rows for n in row],
        *[n for row in grid for n in row],
    )


def test_array_of_100_elements_on_the_stack(tmp_path):
    path = built(tmp_path, program(
        HITS + "\n\nfrom mojobpf.maps import FixedArray\n",
        GUARD.format(need=34) + """\
var cells = FixedArray[UInt16, 100](fill=UInt16(load_u8(data, 2)))
var i = Int(load_u8(data, 0) & 63)
cells[i] += 1
cells[99] = cells[i] + cells[i + 1]
_ = hits.update(1, UInt64(cells[99]))
return Int32(cells[i])
""",
    ))

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        state["hits"][1] = 2 * packet[2] + 1
        return packet[2] + 1

    compare(path, model, ("hits",))


def test_copies_of_arrays_take_no_stack_for_their_elements(tmp_path):
    path = built(tmp_path, program(
        """
from mojobpf.maps import FixedArray


@fieldwise_init
struct Row(TrivialRegisterPassable):
    var number: UInt64
    var cells: FixedArray[UInt8, 64]


comptime rows = HashMap["rows", UInt32, Row, 4]
comptime plain = HashMap["plain", UInt32, FixedArray[UInt8, 64], 4]
""",
        GUARD.format(need=34) + """\
var cells = FixedArray[UInt8, 64](fill=3)
var found = plain.lookup(1)
if found:
    cells = found[]
cells[load_u8(data, 0) & 63] += 1
_ = plain.update(1, cells)
_ = rows.update(2, Row(4, cells))
return Int32(cells[load_u8(data, 1) & 63])
""",
    ))
    cells = [3] * 64

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        cells[packet[0] & 63] = cells[packet[0] & 63] + 1 & 255
        state["plain"][1] = number("64B", *cells)
        state["rows"][2] = number("Q64B", 4, *cells)
        return cells[packet[1] & 63]

    compare(path, model, ("plain", "rows"))


@pytest.mark.parametrize("kind", [
    "Int", "UInt64", "UInt32", "UInt16", "UInt8", "Int32",
])
def test_index_of_any_integer_type(tmp_path, kind):
    path = built(tmp_path, program(
        HISTOGRAM % ("UInt64", 16),
        GUARD.format(need=34) + f"""\
var value = sizes.lookup(0)
var i = {kind}(load_u8(data, 0))
if value and i < 16:
    value[].cells[i] += 1
return 2
""",
    ))
    cells = [0] * 16

    def model(state, packet):
        if len(packet) < 34:
            return DROP
        if packet[0] < 16:
            cells[packet[0]] += 1
        return PASS

    machine = compare(path, model, ())
    assert machine.read_map("sizes")[0] == number("17Q", 0, *cells)


def test_documented_histogram(tmp_path):
    text = (ROOT / "docs" / "sdk.md").read_text()
    section = text.split("### Arrays in keys and values", 1)[1]
    source = section.split("```mojo\n", 1)[1].split("```", 1)[0]
    source = PRELUDE.splitlines()[0] + "\n" + source
    path = built(tmp_path, source, entry="count_sizes")
    packets_seen, cells = 0, [0] * 16

    def model(state, packet):
        nonlocal packets_seen
        packets_seen += 1
        if len(packet) < 1600:
            cells[len(packet) // 100] += 1
        return PASS

    machine = compare(path, model, ())
    assert machine.read_map("sizes")[0] == number(
        "17Q", packets_seen, *cells
    )


# --- atomic add ---------------------------------------------------------

@pytest.mark.parametrize("type_name,bits,amount", [
    ("UInt64", 64, "packet_len(frame) << 30"),
    ("UInt32", 32, "UInt32(packet_len(frame)) << 24"),
    ("Int64", 64, "30 - Int64(packet_len(frame))"),
    ("Int32", 32, "30 - Int32(packet_len(frame))"),
])
def test_atomic_add_of_an_integer_value(tmp_path, type_name, bits, amount):
    path = built(tmp_path, program(
        f'comptime sums = ArrayMap["sums", {type_name}, 2]',
        "var frame = XdpCtx.from_ctx(ctx)\n"
        "var sum = sums.lookup(1)\nif sum:\n"
        f"    sum.add({amount})\n    sum.add(-1)\nreturn 2\n"
        if type_name.startswith("I") else
        "var frame = XdpCtx.from_ctx(ctx)\n"
        "var sum = sums.lookup(1)\nif sum:\n"
        f"    sum.add({amount})\n    sum.add(1)\nreturn 2\n",
    ))

    def model(state, packet):
        size = len(packet)
        change = {
            "UInt64": (size << 30) + 1, "UInt32": (size << 24) + 1,
        }.get(type_name, 29 - size)
        state["sums"][1] = (
            state["sums"].get(1, 0) + change & (1 << bits) - 1
        )
        return PASS

    compare(path, model, ("sums",))


def test_atomic_add_of_signed_fields(tmp_path):
    path = built(tmp_path, program(
        FLOW + """

@fieldwise_init
struct Balance(TrivialRegisterPassable):
    var small: Int32
    var count: UInt32
    var large: Int64


comptime balances = HashMap["balances", UInt32, Balance, 4]
""",
        """\
var change = 100 - Int64(packet_len(XdpCtx.from_ctx(ctx)))
_ = balances.update(1, Balance(-5, 0, 5), BPF_NOEXIST)
var found = balances.lookup(1)
if found:
    atomic_add(found[].small, Int32(change))
    atomic_add(found[].count, 1)
    atomic_add(found[].large, change * 5000000000)
return 2
""",
    ))

    def model(state, packet):
        small, count, large = struct.unpack(
            "<iIq", state["balances"].get(1, number("iIq", -5, 0, 5))
            .to_bytes(16, "little")
        )
        change = 100 - len(packet)
        state["balances"][1] = number(
            "iIq", small + change, count + 1, large + change * 5000000000
        )
        return PASS

    compare(path, model, ("balances",))


def together(path, rounds=60, cpus=4):
    """Run one packet on several CPUs at once; return packets and bytes."""
    machine, rng = Machine(path), random.Random(5)
    packet = bytes(range(64))
    for _ in range(rounds):
        assert set(machine.run_together([packet] * cpus, rng)) == {PASS}
    (stats,) = machine.read_map("flows").values()
    return stats & M64, stats >> 64, rounds * cpus


def test_no_count_is_lost_when_cpus_hit_the_same_entry(tmp_path):
    packets, octets, runs = together(built(tmp_path, flow_table()))
    assert (packets, octets) == (runs, 64 * runs)


def test_plain_additions_do_lose_counts(tmp_path):
    # The control for the test above: this race is real.
    source = flow_table().replace(
        "atomic_add(stats[].packets, 1)", "stats[].packets += 1"
    )
    packets, octets, runs = together(built(tmp_path, source))
    assert packets < runs and octets == 64 * runs


# --- refused programs ---------------------------------------------------

def types(fields, name="Flawed"):
    return FLOW + "\n\n@fieldwise_init\nstruct %s(TrivialRegisterPassable):\n%s\n\n" % (
        name, "".join("    var %s\n" % f for f in fields.split("; "))
    )


SHORT = "a: UInt32; b: UInt8"
HOLE = "a: UInt8; b: UInt64; c: UInt64"
KEYED = 'comptime m = HashMap["m", Flawed, UInt64, 4]'
VALUED = 'comptime m = HashMap["m", UInt32, Flawed, 4]'
FRAME = "var f = XdpCtx.from_ctx(ctx)\n"
ADDRESS = types("a: UInt64; b: UInt64") + KEYED
FLOW_MAP = FLOW + '\ncomptime m = HashMap["m", Flow, Stats, 4]'
END = "return 2\n"

# name: (declarations, body, code, the author's line, words in the
# explanation, words in the remedy)
REFUSED = {
    "padding-after-key-field": (
        types(SHORT) + KEYED, "_ = m.delete(Flawed(1, 2))\n",
        "MBPF335", "_ = m.delete(Flawed(1, 2))",
        ("key type", "'prog.Flawed'", "'m'", "3 unused bytes", "after 'b'"),
        "add an explicit field",
    ),
    "padding-inside-key": (
        types(HOLE) + KEYED, "_ = m.update(Flawed(1, 2, 3), 1)\n",
        "MBPF335", "_ = m.update(Flawed(1, 2, 3), 1)",
        ("key type", "'prog.Flawed'", "7 unused bytes", "after 'a'"),
        "order the fields",
    ),
    "padding-in-value": (
        types(SHORT) + VALUED, "_ = m.update(1, Flawed(1, 2))\n",
        "MBPF335", "_ = m.update(1, Flawed(1, 2))",
        ("value type", "'prog.Flawed'", "3 unused bytes", "after 'b'"),
        "add an explicit field",
    ),
    "padding-in-value-looked-up": (
        types(SHORT) + VALUED, "if m.lookup(1):\n    return 1\n",
        "MBPF335", "if m.lookup(1):", ("value type", "'prog.Flawed'"),
        "add an explicit field",
    ),
    "padding-in-nested-struct": (
        types(SHORT, "Inner") + types("x: Inner; y: UInt64").replace(
            FLOW, "") + KEYED,
        "_ = m.delete(Flawed(Inner(1, 2), 3))\n",
        "MBPF335", "_ = m.delete(Flawed(Inner(1, 2), 3))",
        ("key type", "'prog.Inner'", "3 unused bytes", "after 'b'"),
        "add an explicit field",
    ),
    "pointer-field": (
        types("a: UInt32; p: MutPointer[UInt8, UntrackedOrigin[mut=True]]")
        + VALUED,
        "if m.lookup(1):\n    return 1\n",
        "MBPF335", "if m.lookup(1):",
        ("value type", "'p'", "'prog.Flawed'", "Pointer"), "integers",
    ),
    "float-field": (
        types("a: UInt32; ratio: Float32") + KEYED,
        "_ = m.delete(Flawed(1, 2))\n",
        "MBPF335", "_ = m.delete(Flawed(1, 2))",
        ("key type", "'ratio'", "'prog.Flawed'", "Float32"), "integers",
    ),
    "bool-field": (
        types("a: UInt8; b: Bool") + KEYED,
        "_ = m.delete(Flawed(1, True))\n",
        "MBPF335", "_ = m.delete(Flawed(1, True))",
        ("'b'", "Bool"), "UInt8",
    ),
    "array-of-structs": (
        types("a: StaticTuple[Stats, 2]") + VALUED,
        "if m.lookup(1):\n    return 1\n",
        "MBPF335", "if m.lookup(1):", ("'a'", "StaticTuple", "Stats"), "integers",
    ),
    "array-of-floats": (
        types("a: UInt32; b: FixedArray[Float32, 2]") + VALUED,
        "if m.lookup(1):\n    return 1\n",
        "MBPF335", "if m.lookup(1):",
        ("'b'", "'prog.Flawed'", "FixedArray", "float32"), "integers",
    ),
    "array-of-structs-with-padding": (
        types(SHORT, "Inner") + types("a: FixedArray[Inner, 2]").replace(
            FLOW, "") + VALUED,
        "if m.lookup(1):\n    return 1\n",
        "MBPF335", "if m.lookup(1):", ("'prog.Inner'", "3 unused bytes"),
        "add an explicit field",
    ),
    "add-to-an-element-that-is-a-copy": (
        types("a: UInt32; b: StaticTuple[UInt32, 4]") + VALUED,
        "var h = m.lookup(1)\nif h:\n    atomic_add(h[].b[1], 1)\n",
        "MBPF322", "atomic_add(h[].b[1], 1)", ("local variable",),
        "FixedArray",
    ),
    "element-of-a-large-copy": (
        types("a: UInt64; b: StaticTuple[UInt64, 100]") + VALUED,
        "var h = m.lookup(1)\nif h:\n    h[].b[1] += 1\n",
        "MBPF305", "h[].b[1] += 1", ("array",), "FixedArray",
    ),
    "large-array-set-as-a-whole": (
        types("a: FixedArray[UInt64, 100]") + VALUED,
        "var h = m.lookup(1)\nif h:\n"
        "    h[] = Flawed(FixedArray[UInt64, 100](fill=0))\n",
        "MBPF305", "", ("array",), "in a loop to set or copy",
    ),
    "float-key": (
        'comptime m = HashMap["m", Float32, UInt64, 4]',
        "_ = m.delete(1.5)\n",
        "MBPF335", "_ = m.delete(1.5)", ("key type", "Float32"), "integers",
    ),
    "bool-value": (
        'comptime m = HashMap["m", UInt32, Bool, 4]',
        "_ = m.update(1, True)\n",
        "MBPF335", "_ = m.update(1, True)", ("value type", "Bool"), "UInt8",
    ),
    "empty-struct": (
        FLOW + "\n\nstruct Flawed(TrivialRegisterPassable):\n"
        "    def __init__(out self):\n        pass\n\n\n" + KEYED,
        "_ = m.delete(Flawed())\n",
        "MBPF335", "_ = m.delete(Flawed())", ("'m'", "0 bytes"), "",
    ),
    "address-in-key": (
        ADDRESS, FRAME + "_ = m.update(Flawed(1, UInt64(f.data)), 1)\n",
        "MBPF316", "_ = m.update(Flawed(1, UInt64(f.data)), 1)",
        ("kernel address",), "length",
    ),
    "address-in-value": (
        ADDRESS.replace(KEYED, VALUED),
        FRAME + "_ = m.update(1, Flawed(UInt64(f.data_end) + 1, 0))\n",
        "MBPF316", "_ = m.update(1, Flawed(UInt64(f.data_end) + 1, 0))",
        ("kernel address",), "length",
    ),
    "address-put-in-by-a-helper": (
        ADDRESS + """


@inline(.always)
def make(frame: XdpCtx) -> Flawed:
    return Flawed(3, UInt64(frame.data) & 0xFFFF)
""",
        FRAME + "_ = m.delete(make(f))\n",
        "MBPF316", "", ("kernel address",), "length",
    ),
    "address-in-a-copy": (
        ADDRESS,
        FRAME + "var first = Flawed(1, UInt64(f.data))\n"
        "var second = first\nsecond.a = 5\n_ = m.delete(second)\n",
        "MBPF316", "", ("kernel address",), "length",
    ),
    "address-in-one-of-two-keys": (
        ADDRESS,
        FRAME + "var key = Flawed(1, 2)\nif packet_short(f, 60):\n"
        "    key = Flawed(1, UInt64(f.data))\n_ = m.delete(key)\n",
        "MBPF316", "", ("kernel address",), "length",
    ),
    "map-address-in-struct": (
        FLOW_MAP,
        "var s = m.lookup(Flow(1, 2, 3, 4, 5))\nif s:\n"
        "    s[] = Stats(1, UInt64(s.raw))\n",
        "MBPF316", "s[] = Stats(1, UInt64(s.raw))",
        ("kernel address",), "length",
    ),
    "address-added": (
        HITS, FRAME + "var h = hits.lookup(0)\nif h:\n"
        "    h.add(UInt64(f.data))\n",
        "MBPF316", "h.add(UInt64(f.data))", ("kernel address",), "length",
    ),
    "add-to-16-bits": (
        'comptime m = ArrayMap["m", UInt16, 4]',
        "var h = m.lookup(0)\nif h:\n    h.add(1)\n",
        "MBPF322", "h.add(1)", ("UInt16", "32 and 64 bits"), "per-CPU",
    ),
    "add-to-8-bit-field": (
        types("a: UInt8; b: Int8") + VALUED + "\n",
        "var h = m.lookup(0)\nif h:\n    atomic_add(h[].b, 1)\n",
        "MBPF322", "atomic_add(h[].b, 1)", ("Int8", "32 and 64 bits"),
        "per-CPU",
    ),
    "add-to-a-whole-struct": (
        FLOW_MAP,
        "var s = m.lookup(Flow(1, 2, 3, 4, 5))\nif s:\n"
        "    s.add(Stats(1, 2))\n",
        "MBPF322", "s.add(Stats(1, 2))", ("'prog.Stats'",),
        "atomic_add(value[].field, amount)",
    ),
    "add-to-a-local-copy": (
        FLOW_MAP,
        "var s = m.lookup(Flow(1, 2, 3, 4, 5))\nif s:\n"
        "    var copy = s[]\n    atomic_add(copy.packets, 1)\n"
        "    return Int32(copy.packets)\n",
        "MBPF322", "atomic_add(copy.packets, 1)", ("local variable",),
        "value[]",
    ),
    "key-larger-than-the-stack": (
        types("a: StaticTuple[UInt64, 65]") + KEYED,
        "_ = m.delete(Flawed(StaticTuple[UInt64, 65](fill=1)))\n",
        "MBPF335", "_ = m.delete(Flawed(StaticTuple[UInt64, 65](fill=1)))",
        ("'m'", "520 bytes"), "512",
    ),
}


def test_array_given_to_a_function_that_is_not_inlined(tmp_path):
    source = program(FLOW + """

@no_inline
def total(cells: FixedArray[UInt32, 4]) -> UInt32:
    return cells[0] + cells[3]


comptime m = HashMap["m", UInt32, UInt32, 4]
""", "_ = m.update(1, total(FixedArray[UInt32, 4](fill=2)))\n" + END)
    check_refusal(
        tmp_path, source, "MBPF305", "", ("array",), "remove its @no_inline",
        profile="linux-bpfel-v3-subprog",
    )


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_refused_program_names_code_line_and_remedy(tmp_path, case):
    declarations, body, code, line, words, remedy = REFUSED[case]
    check_refusal(
        tmp_path, program(declarations, body + END), code, line, words,
        remedy,
    )


# --- the first programs a reader sees -----------------------------------

def ipv4_protocol(packet):
    """The protocol number of an IPv4 frame, or None."""
    if len(packet) >= 34 and packet[12:14] == b"\x08\x00":
        return packet[23]
    return None


def test_readme_program(tmp_path):
    text = (ROOT / "README.md").read_text()
    source = text.split("```mojo\n", 1)[1].split("```", 1)[0]
    assert len(source.splitlines()) < 25
    path = built(tmp_path, source, entry="count")

    def model(state, packet):
        protocol = ipv4_protocol(packet)
        if protocol is not None:
            cells = state["proto_packets"]
            cells[protocol] = cells.get(protocol, 0) + 1
        return PASS

    compare(path, model, ("proto_packets",))


def test_protocol_counter_example(tmp_path):
    example = ROOT / "examples" / "protocol_counter"
    source = (example / "protocol_counter.mojo").read_text()
    path = built(tmp_path, source, entry="count_protocols")

    def model(state, packet):
        protocol = ipv4_protocol(packet)
        if protocol is not None:
            packets, octets = divmod(
                state["protocols"].get(protocol, 0), 1 << 64
            )[::-1]
            state["protocols"][protocol] = number(
                "QQ", packets + 1, octets + len(packet)
            )
        return PASS

    machine = compare(path, model, ("protocols",))
    assert machine.nonzero("protocols")
