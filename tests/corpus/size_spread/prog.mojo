# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Keep a histogram of the packet sizes and the last four sizes for each
# protocol: arrays inside a struct value, changed in place, one by an atomic
# add and one by an ordinary store, with a variable index.
# Returns 1 for a short frame, 3 for a new protocol, 4 when the size is one
# of the last four, 2 otherwise.

from mojobpf.maps import FixedArray, HashMap, atomic_add
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)


@fieldwise_init
struct Spread(TrivialRegisterPassable):
    var packets: UInt64
    var cells: FixedArray[UInt32, 16]
    var recent: FixedArray[UInt16, 4]


comptime spreads = HashMap["spreads", UInt32, Spread, 16]


@export
def size_spread(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var protocol = UInt32(load_u8(packet_base(packet_addr(frame, 0)), 23))
    var length = packet_len(frame)
    var spread = spreads.lookup(protocol)
    if not spread:
        var first = Spread(
            1,
            FixedArray[UInt32, 16](fill=0),
            FixedArray[UInt16, 4](fill=0),
        )
        first.recent[0] = UInt16(length)
        _ = spreads.update(protocol, first)
        return 3

    var known = False
    for i in range(len(spread[].recent)):
        if spread[].recent[i] == UInt16(length):
            known = True
    spread[].recent[Int(spread[].packets & 3)] = UInt16(length)
    spread[].packets += 1
    var cell = Int(length // 40)
    if cell < 16:
        atomic_add(spread[].cells[cell], 1)
    return 4 if known else 2
