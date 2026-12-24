# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Add 37 times the packet length to a 16-bit counter per destination port.
# Returns 1 for a short frame, 3 when the counter wrapped, 2 otherwise.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime volume = HashMap["volume", UInt16, UInt16, 64]


@export
def wrapping_u16(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 38):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var port = UInt16(load_u8(data, 36)) << 8 | UInt16(load_u8(data, 37))
    var amount = UInt16(packet_len(frame)) * 37
    var total = volume.lookup(port)
    if not total:
        _ = volume.update(port, amount)
        return 2
    var before = total[]
    total[] += amount
    if total[] < before:
        return 3
    return 2
