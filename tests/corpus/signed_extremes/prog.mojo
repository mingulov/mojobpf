# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Keep the lowest and the highest signed value of the first address byte,
# times 1000, in an array of Int32.
# Returns 3 for a new lowest value, 4 for a new highest one, 2 otherwise.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime extremes = ArrayMap["extremes", Int32, 2]


@export
def signed_extremes(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var value = Int32(Int8(load_u8(data, 0))) * 1000
    var lowest = extremes.lookup(0)
    if lowest and value < lowest[]:
        lowest[] = value
        return 3
    var highest = extremes.lookup(1)
    if highest and value > highest[]:
        highest[] = value
        return 4
    return 2
