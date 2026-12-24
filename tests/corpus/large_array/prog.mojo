# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Mark one of 70000 cells. Keys go up to 131070, so some are out of range.
# Returns 1 for a short frame, 3 when marked, 4 for a key out of range.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime marks = ArrayMap["marks", UInt8, 70000]


@export
def large_array(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var key = (UInt32(load_u8(data, 0)) << 8 | UInt32(load_u8(data, 1))) * 2
    var mark = marks.lookup(key)
    if not mark:
        return 4
    mark[] += 1
    return 3
