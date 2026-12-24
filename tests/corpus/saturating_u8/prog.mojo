# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count packets per TTL in one byte that stops at 3.
# Returns 1 for a short frame, 2 while counting, 3 once the count is full.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime ttls = HashMap["ttls", UInt8, UInt8, 256]


@export
def saturating_u8(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var ttl = load_u8(data, 22)
    var count = ttls.lookup(ttl)
    if not count:
        _ = ttls.update(ttl, 1)
        return 2
    if count[] >= 3:
        return 3
    count[] += 1
    return 2
