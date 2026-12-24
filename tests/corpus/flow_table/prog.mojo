# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count packets and bytes of each flow, and of all flows together, while
# several CPUs run the program at once. No count may be lost.
# Returns 1 for a short frame or one that is not IPv4, 2 for a counted one.

from mojobpf.maps import ArrayMap, BPF_NOEXIST, HashMap, atomic_add
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u32_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)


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


comptime flows = HashMap["flows", Flow, Stats, 1024]
comptime totals = ArrayMap["totals", Stats, 1]


@export
def flow_table(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 38):
        return 1
    var data = packet_base(packet_addr(frame, 0))
    if load_u16_le(data, 12) != 0x0008:
        return 1

    var flow = Flow(
        load_u32_le(data, 26),
        load_u32_le(data, 30),
        load_u16_le(data, 34),
        load_u16_le(data, 36),
        UInt32(load_u8(data, 23)),
    )
    var stats = flows.lookup(flow)
    if not stats:
        # Another CPU may insert the flow first; then this changes nothing.
        _ = flows.update(flow, Stats(0, 0), BPF_NOEXIST)
        stats = flows.lookup(flow)
    var total = totals.lookup(0)
    if not stats or not total:
        return 1
    atomic_add(stats[].packets, 1)
    atomic_add(stats[].bytes, packet_len(frame))
    atomic_add(total[].packets, 1)
    atomic_add(total[].bytes, packet_len(frame))
    return 2
