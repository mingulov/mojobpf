# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Keep a record of several fields for each destination port: changed in
# place, written as a whole through the pointer, and stored by update().
# Returns 1 for a short frame, 3 for a new port, 4 when 20 packets start a
# new record that keeps the totals, 2 otherwise.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)


@fieldwise_init
struct Range(TrivialRegisterPassable):
    var shortest: UInt16
    var longest: UInt16


@fieldwise_init
struct Usage(TrivialRegisterPassable):
    var bytes: UInt64
    var lengths: Range
    var packets: UInt16
    var periods: UInt8
    var balance: Int8


comptime ports = HashMap["ports", UInt16, Usage, 64]


@export
def port_usage(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 38):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var port = load_u16_le(data, 36)
    var length = UInt16(packet_len(frame))
    var change = Int8(load_u8(data, 0) & 3) - 2
    var usage = ports.lookup(port)
    if not usage:
        _ = ports.update(
            port, Usage(UInt64(length), Range(length, length), 1, 0, change)
        )
        return 3
    if usage[].packets == 20:
        var next = usage[]
        next.bytes += UInt64(length)
        next.lengths = Range(length, length)
        next.packets = 1
        next.periods += 1
        usage[] = next
        return 4
    usage[].bytes += UInt64(length)
    usage[].packets += 1
    usage[].balance += change
    if length < usage[].lengths.shortest:
        usage[].lengths.shortest = length
    if length > usage[].lengths.longest:
        usage[].lengths.longest = length
    return 2
