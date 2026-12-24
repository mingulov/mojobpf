# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Refused by the kernel: the guard covers 34 bytes, the read is the 35th.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime hits = ArrayMap["hits", UInt64, 256]


@export
def refused_past_guard(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var hit = hits.lookup(UInt32(load_u8(data, 34)))
    if hit:
        hit[] += 1
    return 2
