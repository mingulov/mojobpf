# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Store a value per key in an LRU map that is far too small, and in a hash
# map that is large enough. An insert must succeed and be readable at once.
# Returns 1 for a short frame, 2 when it is, 4 when it is not.

from mojobpf.maps import HashMap, LruHashMap
from mojobpf.packet import (
    XdpCtx,
    load_u32_le,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime recent = LruHashMap["recent", UInt32, UInt64, 32]
comptime all_keys = HashMap["all_keys", UInt32, UInt64, 1024]


@export
def lru_eviction(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var key = load_u32_le(data, 0)
    var value = packet_len(frame) << 32 | UInt64(key)
    _ = all_keys.update(key, value)
    if recent.update(key, value) != 0:
        return 4
    var stored = recent.lookup(key)
    if stored and stored[] == value:
        return 2
    return 4
