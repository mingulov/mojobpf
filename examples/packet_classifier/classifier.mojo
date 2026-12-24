# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Drop a packet if bit 0 of byte 14 is set.
#
# Returns XDP_DROP (1) for such a packet, else XDP_PASS (2). A packet of
# fewer than 15 bytes passes. Shows a length check before a packet read.

from mojobpf.packet import (
    XDP_DROP,
    XDP_PASS,
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)


@export
def xdp_entry(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var pkt = XdpCtx.from_ctx(ctx)
    if packet_short(pkt, 15):
        return Int32(XDP_PASS)
    var base = packet_base(packet_addr(pkt, 0))
    var eth_last = load_u8(base, 14)
    if (eth_last & 1) == 1:
        return Int32(XDP_DROP)
    return Int32(XDP_PASS)
