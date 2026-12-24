# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Look up twelve packet bytes until one is on the list, and count that hit.
# When none is, add the last byte to the list.
# Returns 1 for a short frame, 10 plus the position of a hit, 2 otherwise.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime listed = HashMap["listed", UInt8, UInt32, 64]


@export
def search_loop(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    for i in range(12):
        var hit = listed.lookup(load_u8(data, i))
        if hit:
            hit[] += 1
            return Int32(10 + i)
    _ = listed.update(load_u8(data, 11), 1)
    return 2
