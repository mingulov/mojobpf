# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Track open connections by address and ports. A SYN inserts one, a FIN or
# RST deletes it, any other packet is counted.
# Returns 1 for a short frame, 3 after an insert, 4 after a delete, 5 for a
# delete of an unknown connection, 2 for a counted packet, 6 for a stray.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u32_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime open = HashMap["open", UInt64, UInt64, 512]


@export
def connections(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 54):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var ports = UInt64(load_u32_le(data, 34))
    var connection = UInt64(load_u32_le(data, 26)) << 32 | ports
    var flags = load_u8(data, 47)
    if flags & 0x02 != 0:
        _ = open.update(connection, 1)
        return 3
    if flags & 0x05 != 0:
        if open.delete(connection) == 0:
            return 4
        return 5
    var count = open.lookup(connection)
    if not count:
        return 6
    count[] += 1
    return 2
