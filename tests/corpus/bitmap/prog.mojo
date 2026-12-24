# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Remember every source port in a bitmap of 1024 words.
# Returns 1 for a short frame, 3 for a new port, 2 for a known one.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime ports = ArrayMap["ports", UInt64, 1024]


@export
def bitmap(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 38):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var port = UInt32(load_u8(data, 34)) << 8 | UInt32(load_u8(data, 35))
    var word = ports.lookup(port >> 6)
    if not word:
        return 0
    var bit = UInt64(1) << UInt64(port & 63)
    if word[] & bit != 0:
        return 2
    word[] |= bit
    return 3
