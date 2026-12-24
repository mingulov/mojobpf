# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Compare 32-bit sequence numbers that wrap around, per source port, and use
# the 32-bit difference as a 64-bit key.
# Returns 1 for a short frame, 2 for a first packet, 3 for a sequence number
# ahead of the last one, 4 for one behind it.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u32_le,
    packet_addr,
    packet_base,
    packet_short,
)

comptime latest = HashMap["latest", UInt16, UInt32, 128]
comptime gaps = HashMap["gaps", UInt64, Int32, 1024]


@export
def sequence_gap(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 54):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var port = load_u16_le(data, 34)
    var sequence = load_u32_le(data, 38)
    var last = latest.lookup(port)
    if not last:
        _ = latest.update(port, sequence)
        return 2
    var gap = sequence - last[]
    _ = gaps.update(UInt64(gap), Int32(gap))
    last[] = sequence
    if Int32(gap) < 0:
        return 4
    return 3
