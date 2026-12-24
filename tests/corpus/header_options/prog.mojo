# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count UDP destination ports behind an IPv4 header of variable length.
# Returns 1 for a short frame, 2 for anything but UDP over IPv4, 4 when the
# UDP header is cut off, 3 when counted.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    addr_short,
    load_u16_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime ports = HashMap["ports", UInt16, UInt64, 128]


@export
def header_options(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    if load_u16_le(data, 12) != 0x0008 or load_u8(data, 23) != 17:
        return 2
    var offset = UInt64(load_u8(data, 14) & 15) * 4 + 14
    var start = packet_addr(frame, offset)
    if addr_short(start, frame, 8):
        return 4
    var port = load_u16_le(packet_base(start), 2)
    var count = ports.lookup(port)
    if count:
        count[] += 1
    else:
        _ = ports.update(port, 1)
    return 3
