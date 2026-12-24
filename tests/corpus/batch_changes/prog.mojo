# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Change six entries per packet in a loop: store the packet length times the
# round for even rounds, delete the entry for odd ones.
# Returns 1 for a short frame, else 10 plus the number of keys to delete
# that did not exist.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime table = HashMap["table", UInt16, UInt64, 32]


@export
def batch_changes(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var length = packet_len(frame)
    var absent = Int32(0)
    for i in range(6):
        var key = UInt16(load_u8(data, i) & 15) + 500
        if i & 1 == 0:
            _ = table.update(key, length * UInt64(i))
        elif table.delete(key) != 0:
            absent += 1
    return 10 + absent
