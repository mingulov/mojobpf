# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count packets and bytes of each IPv4 protocol in two arrays.
# Returns 1 for a short frame, 2 for anything but IPv4, 3 when counted.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime packets = ArrayMap["proto_packets", UInt64, 256]
comptime octets = ArrayMap["proto_bytes", UInt64, 256]


@export
def protocols(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    if load_u8(data, 12) != 0x08 or load_u8(data, 13) != 0x00:
        return 2
    var protocol = UInt32(load_u8(data, 23))
    var seen = packets.lookup(protocol)
    if seen:
        seen[] += 1
    var total = octets.lookup(protocol)
    if total:
        total[] += packet_len(frame)
    return 3
