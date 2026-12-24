# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count odd and even lengths in different maps with the same code after the
# branch.
# Returns 1 for a short frame, 2 for an existing entry, 3 for a new one.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime odd = HashMap["odd", UInt32, UInt64, 64]
comptime even = HashMap["even", UInt32, UInt64, 64]


@export
def either_map(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var key = UInt32(load_u8(data, 5))
    var is_odd = packet_len(frame) & 1 == 1
    var hit = odd.lookup(key) if is_odd else even.lookup(key)
    if hit:
        hit[] += 1
        return 2
    if is_odd:
        _ = odd.update(key, 1)
    else:
        _ = even.update(key, 1)
    return 3
