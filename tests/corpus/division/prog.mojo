# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Divide the packet length into 0 to 7 parts and count sizes and remainders.
# Returns 1 for a short frame, 4 for zero parts, 2 for an even split, 3 for
# a remainder.

from mojobpf.maps import ArrayMap, HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime sizes = HashMap["sizes", UInt64, UInt64, 1024]
comptime rests = ArrayMap["rests", UInt64, 7]


@export
def division(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var parts = UInt64(load_u8(data, 5) & 7)
    if parts == 0:
        return 4
    var length = packet_len(frame)
    var size = length // parts
    var rest = length % parts
    _ = sizes.update(size, parts)
    var count = rests.lookup(UInt32(rest))
    if count:
        count[] += 1
    if rest == 0:
        return 2
    return 3
