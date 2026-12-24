# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Drop a packet if bit 0 of byte 14 is set, with the test in a function
# that is not inlined.
#
# Returns XDP_DROP (1) or XDP_PASS (2); a packet of fewer than 15 bytes
# passes. Shows a BPF-to-BPF call: `@no_inline`, under the profile
# `linux-bpfel-v3-subprog`.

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
@no_inline
def decide(byte_val: UInt64) abi("C") -> UInt64:
    if (byte_val & 1) == 1:
        return UInt64(XDP_DROP)
    return UInt64(XDP_PASS)


@export
def xdp_entry(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var pkt = XdpCtx.from_ctx(ctx)
    if packet_short(pkt, 15):
        return Int32(XDP_PASS)
    var base = packet_base(packet_addr(pkt, 0))
    var eth_last = load_u8(base, 14)
    var action = decide(UInt64(eth_last))
    return Int32(action)
