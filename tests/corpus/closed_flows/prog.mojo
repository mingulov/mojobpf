# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Track open connections under a key with both addresses as bytes, inside
# a nested struct. A SYN inserts one, a FIN or RST deletes it by its key.
# Returns 1 for a short frame, 3 after an insert, 4 after a delete, 5 for a
# delete of an unknown connection, 2 for a counted packet, 6 for a stray.

from std.utils import StaticTuple

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)


@fieldwise_init
struct Endpoint(TrivialRegisterPassable):
    var address: StaticTuple[UInt8, 4]
    var port: UInt16


@fieldwise_init
struct Connection(TrivialRegisterPassable):
    var client: Endpoint
    var server: Endpoint


comptime open = HashMap["open", Connection, UInt32, 512]


@inline(.always)
def endpoint(
    data: MutPointer[UInt8, MutAnyOrigin], address: Int, port: Int
) -> Endpoint:
    var bytes = StaticTuple[UInt8, 4](fill=0)
    comptime for i in range(4):
        bytes[i] = load_u8(data, address + i)
    return Endpoint(bytes, load_u16_le(data, port))


@export
def closed_flows(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 54):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var connection = Connection(endpoint(data, 26, 34), endpoint(data, 30, 36))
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
    count.add(1)
    return 2
