# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Hold pointers to two cells of one map, which may be the same cell, and
# change both in turn.
# Returns 1 for a short frame, 3 for the same cell, 2 for different ones.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime cells = ArrayMap["cells", UInt64, 8]


@export
def two_pointers(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var i = UInt32(load_u8(data, 0) & 7)
    var j = UInt32(load_u8(data, 5) & 7)
    var first = cells.lookup(i)
    var second = cells.lookup(j)
    if not first or not second:
        return 0
    first[] += 3
    second[] = second[] * 2 + first[]
    first[] ^= 0x55
    if i == j:
        return 3
    return 2
