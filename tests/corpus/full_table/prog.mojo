# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count packets for up to four addresses; there are eight. The others find
# the table full.
# Returns 1 for a short frame, 3 for a new entry, 2 for a known one, 4 when
# the table is full.

from mojobpf.maps import ArrayMap, HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime table = HashMap["table", UInt32, UInt64, 4]
comptime refused = ArrayMap["refused", UInt64, 1]


@export
def full_table(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var key = UInt32(load_u8(data, 5)) + 1000
    var count = table.lookup(key)
    if count:
        count[] += 1
        return 2
    if table.update(key, 1) == 0:
        return 3
    var missed = refused.lookup(0)
    if missed:
        missed[] += 1
    return 4
