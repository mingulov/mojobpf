# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# classifier.mojo with `== 0` for `== 1`: drops when the bit is clear.
# The tests use it to check that they see a change of behavior.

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
    if (eth_last & 1) == 0:
        return Int32(XDP_DROP)
    return Int32(XDP_PASS)
