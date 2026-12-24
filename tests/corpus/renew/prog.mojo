# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count packets per address. The fourth packet deletes the entry and starts
# a new one with the packet's length.
# Returns 1 for a short frame, 2 for a counted packet, 3 for a renewed entry
# and 4 for a new one, plus 100 if any call failed.

from mojobpf.maps import BPF_NOEXIST, HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime entries = HashMap["entries", UInt32, UInt32, 16]


@export
def renew(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var key = UInt32(load_u8(data, 5)) << 24
    var value = UInt32(1)
    var status = Int64(0)
    var action = Int32(4)
    var entry = entries.lookup(key)
    if entry:
        if entry[] & 3 != 3:
            entry[] += 1
            return 2
        status = entries.delete(key)
        value = UInt32(packet_len(frame)) & ~3
        action = 3
    status |= entries.update(key, value, BPF_NOEXIST)
    if status != 0:
        action += 100
    return action
