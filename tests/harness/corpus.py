# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""The behaviour corpus: programs, packets and the comparison.

``tests/corpus/<name>/`` holds one Mojo program, its build manifest and a
C reference written from the same description. Both sides see the same
packets and must give the same return values and the same map contents.
Compiling the reference with ``PLANTED_BUG`` adds one mistake, which the
comparison must notice.

An observation is what one object did in the guest, as
``corpus_guest.py`` reports it::

    {"returns": [2, 3, ...],
     "maps": {"hits": {"facts": [kind, key size, value size, entries],
                       "entries": {"00000000": ["0100000000000000"]}}}}

Keys and values are hex bytes in memory order. A per-CPU value is a list
with one item per CPU. Array cells that are zero on every CPU are left
out, so a cell missing on one side counts as zero there.
"""

import os
import random
import re
import struct
from dataclasses import dataclass, field

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
CORPUS_DIR = os.path.join(REPO_ROOT, "tests", "corpus")
HEADER = os.path.join(CORPUS_DIR, "bpf.h")
ARRAY_KINDS = (2, 6)


@dataclass(frozen=True)
class Program:
    """What the packets must bring about, so that no branch stays idle.

    ``returns`` is the exact set of return values, or the least number
    of different ones where the value is a digest. Then ``ranges`` lists
    first and last values between which at least one result must lie.
    ``filled`` names map keys that must hold a nonzero value at the end.
    """

    returns: object
    filled: dict = field(default_factory=dict)
    # LRU maps that evict, each with the map that keeps every entry.
    evicting: dict = field(default_factory=dict)
    # What runs it: "xdp", "tc", "tracepoint", or "numbers" for an XDP
    # program that takes two numbers instead of a frame.
    kind: str = "xdp"
    ranges: tuple = ()
    # First run every packet this many times on all CPUs at once. The
    # program must then give the same maps in any order of execution. Enough
    # rounds outlast the time that a busy host gives to one CPU of the guest.
    # In a shorter run the CPUs may take turns, and no bug can show.
    rounds: int = 0


ENOENT, E2BIG, EEXIST, EINVAL = -2, -7, -17, -22


def _numbers(cells):
    """A program that calculates and has one digest per operation."""
    return Program(
        250, {"results": range(cells)}, kind="numbers", ranges=((1, 1),)
    )


PROGRAMS = {
    "array_errors": Program({1, 0, E2BIG, EEXIST, EINVAL}),
    "batch_changes": Program({1, 10, 11, 12, 13}),
    "bit_operations": _numbers(40),
    "bitmap": Program({1, 2, 3}),
    "byte_votes": Program({1, 2, 3}, {"winners": range(8)}),
    "called_function": Program(
        40, {"slots": range(16)}, ranges=((1, 1),)
    ),
    "checked_long_loop": Program(
        {2, 3}, {"digits": range(16), "sums": (2, 3)}
    ),
    "checked_in_function": Program({1, 2, 3}),
    "chosen_byte": Program({1, 2, 3}),
    "closed_flows": Program({1, 2, 3, 4, 5, 6}),
    "comparisons": _numbers(40),
    "connections": Program({1, 2, 3, 4, 5, 6}),
    "conversions": _numbers(84),
    "counted_long_loop": Program(
        {2, 3}, {"digits": range(16), "lengths": [0]}
    ),
    "cpu_flows": Program({1, 2, 3}),
    "division": Program({1, 2, 3, 4}, {"rests": range(7)}),
    "either_map": Program({1, 2, 3}, {"odd": range(8), "even": range(8)}),
    "flow_bytes": Program({1, 2, 3}),
    "flow_table": Program({1, 2}, {"totals": [0]}, rounds=5000),
    "full_table": Program({1, 2, 3, 4}, {"refused": [0]}),
    "header_options": Program({1, 2, 3, 4}),
    "index_forms": Program({1, 2, 3}),
    "insert_once": Program({1, 2, 3}, {"last_error": [0]}),
    "ip_checksum": Program({1, 2, 3, 4}, {"results": [0, 1]}),
    "large_array": Program({1, 3, 4}),
    "length_histogram": Program({2}, {"buckets": range(5)}),
    "long_loop": Program(100, {"digest": [0]}, ranges=((1, 1),)),
    "lru_counters": Program({1, 2, 3}),
    "lru_eviction": Program({1, 2}, evicting={"recent": "all_keys"}),
    "many_live_values": Program(
        100, ranges=((1, 1), (2, 999999), (1000000, 1999999))
    ),
    "many_maps": Program({1, 0, 2, 3, 4}),
    "odd_offsets": _numbers(26),
    "percpu_counters": Program({1, 2, 3}, {"packets": range(4)}),
    "percpu_table": Program({1, 2, 3, 4}),
    "port_usage": Program({1, 2, 3, 4}),
    "protocols": Program({1, 2, 3}, {"proto_bytes": [1, 6, 17]}),
    "renew": Program({1, 2, 3, 4}),
    "replace_only": Program({1, 2, 3, ENOENT}),
    "saturating_u8": Program({1, 2, 3}),
    "search_loop": Program({1, 2} | set(range(10, 22))),
    "sequence_gap": Program({1, 2, 3, 4}),
    "shift_counts": _numbers(56),
    "shift_history": Program({2, 3}, {"history": range(8)}),
    "signed_balance": Program({1, 2, 3}, {"quarter": range(8)}),
    "signed_extremes": Program({1, 2, 3, 4}, {"extremes": [0, 1]}),
    "signed_numbers": _numbers(84),
    "size_spread": Program({1, 2, 3, 4}),
    "sort_on_stack": Program(40, ranges=((1, 1),)),
    "spilled_numbers": _numbers(4),
    "state_machine": Program({1, 4, 10, 11, 12}),
    "table_scan": Program({1, 2, 3}),
    "tc_filter": Program({0, 2}, {"decisions": range(3)}, kind="tc"),
    "tracepoint_calls": Program(
        set(), {"halves": [0, 1]}, kind="tracepoint"
    ),
    "two_pointers": Program({1, 2, 3}, {"cells": range(8)}),
    "unsigned_numbers": _numbers(64),
    "value_as_key": Program({1, 3, 4}, {"classes": range(8)}),
    "vlan_offset": Program({1, 2, 3}),
    "wrapping_u16": Program({1, 2, 3}),
}

# These build, and the verifier must refuse them for this reason.
REFUSED = {
    "refused_endless_loop": "infinite loop detected",
    "refused_narrow_index": "invalid access to map value",
    "refused_null_check": "invalid mem access 'map_value_or_null'",
    "refused_past_guard": "invalid access to packet, off=34 size=1",
    "refused_signed_index": "register with unbounded min value",
    "refused_wrong_check": "invalid mem access 'map_value_or_null'",
}


def packets():
    """Return the packets every program sees, always the same ones.

    Ethernet frames of 14 to 700 bytes: mostly IPv4 with few addresses
    and ports, so that programs meet known entries as well as new ones.
    Some have a VLAN tag, IPv4 options, a wrong checksum or are cut off.
    """
    rng = random.Random(20261224)
    return [_packet(rng, index) for index in range(400)]


def _packet(rng, index):
    options = rng.choice((0, 0, 0, 4, 12))
    protocol = rng.choice((1, 6, 6, 6, 17, 17, 255))
    total = rng.choice((64, 90, 127, 128, 129, 200, 201, 256, 400, 512, 700))
    header = struct.pack(
        ">BBHHHBBH4s4s", 0x45 + options // 4, 0, total - 14, index, 0,
        rng.choice((1, 64, 64, 128, 255, rng.randrange(256))), protocol, 0,
        bytes((10, 0, 0, rng.randrange(1, 9))),
        bytes((10, 0, 1, rng.choice((1, 2, 130, 200)))),
    ) + rng.randbytes(options)
    checksum = _checksum(header) ^ (rng.random() < 0.3)
    header = header[:10] + struct.pack(">H", checksum) + header[12:]
    transport = struct.pack(
        ">HHIIBB", rng.choice((1024, 1025, 40000, rng.randrange(65536))),
        rng.choice((23, 53, 80, 443, 2323)), rng.randrange(1 << 32),
        rng.randrange(1 << 32), 0x50,
        rng.choice((0x02, 0x10, 0x10, 0x18, 0x11, 0x04)),
    )
    link = rng.randbytes(5) + bytes((rng.randrange(8),)) + rng.randbytes(6)
    if rng.random() < 0.1:
        link += struct.pack(">HH", 0x8100, rng.randrange(1, 9))
    kind = 0x0800 if rng.random() < 0.85 else rng.choice((0x86DD, 0x0806))
    data = link + struct.pack(">H", kind) + header + transport
    data += rng.randbytes(max(0, total - len(data)))
    if rng.random() < 0.15:
        data = data[:rng.choice((14, 17, 19, 20, 33, 34, 37, 40, 53, 63))]
    return data[:total]


def _checksum(header):
    total = sum(struct.unpack(">%dH" % (len(header) // 2), header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


# Zero, the limits of every width, signed and unsigned, and a few between.
EDGES = (
    0, 1, 2, 7, -1, -2, -7, 1 << 7, -1 << 7, (1 << 7) - 1, 255, 1 << 15,
    -1 << 15, (1 << 15) - 1, (1 << 16) - 1, 1 << 31, -1 << 31,
    (1 << 31) - 1, (1 << 32) - 1, 1 << 63, (1 << 63) - 1,
)


def number_packets():
    """Packets with two 64-bit numbers in front, always the same ones.

    Every pair of ``EDGES``, a few more, then random numbers of all lengths. Random
    bytes follow. The last packets are too short for both numbers.
    """
    rng = random.Random(20261225)
    pairs = [(a, b) for a in EDGES for b in EDGES]
    # A shift by the width and one less, and a number that programs compare to.
    pairs += [(a, b) for a in (-7, 100) for b in (8, 16, 31, 32, 63, 64, 100)]
    for _ in range(250):
        pairs.append([
            rng.getrandbits(rng.choice((4, 8, 16, 32, 64))) for _ in "ab"
        ])
    data = [
        struct.pack("<QQ", a & (1 << 64) - 1, b & (1 << 64) - 1)
        + rng.randbytes(48) for a, b in pairs
    ]
    return data + [item[:size] for size, item in zip((14, 15), data)]


def packets_for(kind):
    """The packets that a program of this kind can be run on.

    Newer kernels refuse to test-run a traffic control program on a
    frame without a whole IP header, 20 bytes or 40 for IPv6.
    """
    if kind == "numbers":
        return number_packets()
    if kind != "tc":
        return packets()
    return [
        data for data in packets()
        if len(data) >= (54 if data[12:14] == b"\x86\xdd" else 34)
    ]


def _number(text):
    return int.from_bytes(bytes.fromhex(text), "little")


def _show(value):
    if value is None:
        return "no entry"
    numbers = [_number(item) for item in value]
    if len(numbers) == 1:
        return "%d" % numbers[0]
    return "%s per CPU" % numbers


def _signed(value):
    return value - (1 << 32) if value >> 31 else value


def _map_difference(name, title, ours, reference):
    if ours["facts"] != reference["facts"]:
        return "%s: map %s: kind, sizes and entries are %s, in C %s" % (
            title, name, ours["facts"], reference["facts"]
        )
    left, right = ours["entries"], reference["entries"]
    for key in sorted(set(left) | set(right), key=_number):
        if left.get(key) != right.get(key):
            missing = (
                "0" if ours["facts"][0] in ARRAY_KINDS else "no entry"
            )
            return "%s: map %s, key %d: ours %s, C %s" % (
                title, name, _number(key),
                *(_show(side[key]) if key in side else missing
                  for side in (left, right)),
            )
    return None


def _eviction_problem(name, shadow, title, side, maps):
    """Check the part of an evicting map that the kernel defines.

    Which entries survive is the kernel's choice. Each survivor must
    hold the last value stored under its key, which ``shadow`` keeps.
    """
    entries, stored = maps[name]["entries"], maps[shadow]["entries"]
    limit = maps[name]["facts"][3]
    if not 0 < len(entries) <= limit < len(stored):
        return "%s: map %s holds %d of %d keys in %s, its limit is %d" % (
            title, name, len(entries), len(stored), side, limit
        )
    for key in sorted(entries, key=_number):
        if entries[key] != stored.get(key):
            return "%s: map %s, key %d: %s holds %s, last stored %s" % (
                title, name, _number(key), side, _show(entries[key]),
                _show(stored.get(key)),
            )
    return None


def refusal(log):
    """The verifier's own reason, out of the log of a refused load.

    It stands behind the last instruction the verifier looked at and
    before its statistics or, on newer kernels, its long explanation.
    """
    text = log.partition("BEGIN PROG LOAD LOG --")[2] or log
    lines = re.split(r"(?m)^(?:processed \d+ insns|Verification failed)",
                     text)[0].splitlines()
    reason = []
    for line in reversed(lines):
        if re.match(r"\d+: |; |from \d+|mark_precise|\[\.\.\.\]", line):
            break
        if line.strip():
            reason.insert(0, line.strip())
    return "; ".join(reason) or "no reason in the log"


def difference(name, ours, reference, inputs):
    """Describe the first difference, or return None.

    ``inputs`` are the packets in the order both sides saw them.
    """
    title = "program %s" % name
    left, right = ours["returns"], reference["returns"]
    if len(left) != len(right):
        return "%s: ours ran %d times, C %d times" % (
            title, len(left), len(right)
        )
    for index, (mine, theirs) in enumerate(zip(left, right)):
        if mine != theirs:
            packet = inputs[index]
            return "%s: packet %d (%d bytes, %s): ours returned %d, C %d" % (
                title, index, len(packet), packet[:54].hex(),
                _signed(mine), _signed(theirs),
            )
    if set(ours["maps"]) != set(reference["maps"]):
        return "%s: ours has maps %s, C %s" % (
            title, sorted(ours["maps"]), sorted(reference["maps"])
        )
    evicting = PROGRAMS[name].evicting
    for table in sorted(ours["maps"]):
        if table in evicting:
            pairs = (("ours", ours), ("C", reference))
            for side, seen in pairs:
                found = _eviction_problem(
                    table, evicting[table], title, side, seen["maps"]
                )
                if found:
                    return found
            continue
        found = _map_difference(
            table, title, ours["maps"][table], reference["maps"][table]
        )
        if found:
            return found
    return None


def idle_branches(name, seen):
    """Describe what the packets failed to bring about, or return None."""
    program = PROGRAMS[name]
    values = {_signed(value) for value in seen["returns"]}
    if isinstance(program.returns, int):
        if len(values) < program.returns:
            return "program %s: only %d different results, want %d" % (
                name, len(values), program.returns
            )
    elif values != program.returns:
        return "program %s: returned %s, want exactly %s" % (
            name, sorted(values), sorted(program.returns)
        )
    for first, last in program.ranges:
        if not any(first <= value <= last for value in values):
            return "program %s: no result from %d to %d" % (
                name, first, last
            )
    for table, keys in program.filled.items():
        entries = seen["maps"][table]["entries"]
        filled = {
            _number(key) for key, value in entries.items()
            if any(_number(item) for item in value)
        }
        if not set(keys) <= filled:
            return "program %s: map %s has nothing under %s" % (
                name, table, sorted(set(keys) - filled)
            )
    return None
