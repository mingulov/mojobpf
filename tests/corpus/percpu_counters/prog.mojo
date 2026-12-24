# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count packets and bytes in per-CPU arrays with values of 8 and 4 bytes.
# Returns 1 for a short frame, 3 for every fourth packet of a cell, 2
# otherwise.

from mojobpf.maps import PercpuArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime octets = PercpuArrayMap["octets", UInt64, 4]
comptime packets = PercpuArrayMap["packets", UInt32, 4]


@export
def percpu_counters(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var cell = UInt32(load_u8(data, 5) & 3)
    var total = octets.lookup(cell)
    if total:
        total[] += packet_len(frame)
    var count = packets.lookup(cell)
    if not count:
        return 0
    count[] += 1
    if count[] & 3 == 0:
        return 3
    return 2
