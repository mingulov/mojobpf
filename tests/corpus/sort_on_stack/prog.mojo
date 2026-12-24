# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Copy seven packet bytes to a local array, sort them with nested loops and
# count the median.
# Returns 1 for a short frame, else the median.

from std.collections import Array

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime medians = ArrayMap["medians", UInt32, 256]


@export
def sort_on_stack(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var storage = Array[UInt8, 7](uninitialized=True)
    var cells = storage.unsafe_ptr()
    for i in range(7):
        cells[unsafe_offset=i] = load_u8(data, i)
    for i in range(6):
        for j in range(6 - i):
            var left = cells[unsafe_offset=j]
            var right = cells[unsafe_offset=j + 1]
            if left > right:
                cells[unsafe_offset=j] = right
                cells[unsafe_offset=j + 1] = left
    var median = UInt32(cells[unsafe_offset=3])
    var count = medians.lookup(median)
    if count:
        count[] += 1
    return Int32(median)
