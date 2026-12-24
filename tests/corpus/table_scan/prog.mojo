# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Store the packet length in one of 300 cells, then add up all cells with
# one lookup per round and store the sum.
# Returns 1 for a short frame, 3 when the sum is odd, 2 when it is even.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime cells = ArrayMap["cells", UInt32, 300]
comptime total = ArrayMap["total", UInt64, 1]


@export
def table_scan(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var at = UInt32(load_u8(data, 0)) + UInt32(load_u8(data, 5)) * 8
    _ = cells.update(at, UInt32(packet_len(frame)))
    var sum = UInt64(0)
    for i in range(300):
        var cell = cells.lookup(UInt32(i))
        if cell:
            sum += UInt64(cell[])
    _ = total.update(0, sum)
    return Int32(2 + (sum & 1))
