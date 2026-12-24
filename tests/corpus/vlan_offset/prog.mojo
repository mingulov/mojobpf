# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count the inner protocol of frames with and without a VLAN tag. The tag
# moves the header by four bytes.
# Returns 1 for a short frame, 2 for an untagged frame, 3 for a tagged one.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime types = HashMap["types", UInt16, UInt32, 512]
comptime tags = HashMap["tags", UInt16, UInt32, 512]


@export
def vlan_offset(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 18):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var at = 12
    var action = Int32(2)
    if load_u16_le(data, 12) == 0x0081:
        at = 16
        action = 3
        var tag = load_u16_le(data, 14)
        _ = tags.update(tag, UInt32(packet_len(frame)))
    var kind = load_u16_le(data, at)
    var count = types.lookup(kind)
    if count:
        count[] += 1
    else:
        _ = types.update(kind, 1)
    return action
