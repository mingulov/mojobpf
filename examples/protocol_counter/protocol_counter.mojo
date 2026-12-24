# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count IPv4 packets and bytes per IP protocol, and pass every frame.

from mojobpf.maps import BPF_NOEXIST, HashMap, atomic_add
from mojobpf.packet import (
    XDP_PASS,
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)


@fieldwise_init
struct Totals(TrivialRegisterPassable):
    var packets: UInt64
    var bytes: UInt64


# The key is the protocol number: 1 is ICMP, 6 is TCP, 17 is UDP.
comptime protocols = HashMap["protocols", UInt32, Totals, 256]


@export
def count_protocols(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    # Ethernet and IPv4 headers take at least 34 bytes.
    if packet_short(frame, 34):
        return XDP_PASS
    var data = packet_base(packet_addr(frame, 0))
    # Bytes 12 and 13 are the Ethernet type. 0x0800 is IPv4.
    if load_u8(data, 12) != 0x08 or load_u8(data, 13) != 0x00:
        return XDP_PASS
    var protocol = UInt32(load_u8(data, 23))

    var totals = protocols.lookup(protocol)
    if not totals:
        # BPF_NOEXIST keeps the entry that another CPU may just have made.
        _ = protocols.update(protocol, Totals(0, 0), BPF_NOEXIST)
        totals = protocols.lookup(protocol)
    if totals:
        atomic_add(totals[].packets, 1)
        atomic_add(totals[].bytes, packet_len(frame))
    return XDP_PASS
