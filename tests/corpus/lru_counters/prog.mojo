# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count packets per address in an LRU map that never fills up.
# Returns 1 for a short frame, 2 for a known address, 3 for a new one.

from mojobpf.maps import LruHashMap
from mojobpf.packet import (
    XdpCtx,
    load_u32_le,
    packet_addr,
    packet_base,
    packet_short,
)

comptime recent = LruHashMap["recent", UInt32, UInt64, 4096]


@export
def lru_counters(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var address = load_u32_le(data, 30)
    var count = recent.lookup(address)
    if count:
        count[] += 1
        return 2
    _ = recent.update(address, 1)
    return 3
