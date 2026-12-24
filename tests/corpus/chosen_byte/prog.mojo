# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Two checks that have to stay with the number that they check. The address of
# a byte chosen by the packet is checked, and used only after a map lookup. The
# last digits of four bytes are checked in a loop short enough to be unrolled.
# Returns 1 for a short frame, 3 if the chosen byte is outside, 2 otherwise.

from mojobpf.maps import ArrayMap, FixedArray
from mojobpf.packet import (
    XdpCtx, load_u8, packet_addr, packet_base, packet_short
)


@fieldwise_init
struct Table(TrivialRegisterPassable):
    var total: UInt64
    var digits: FixedArray[UInt64, 10]


comptime tables = ArrayMap["tables", Table, 1]


@export
def chosen_byte(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 15):
        return 1
    var data = packet_base(packet_addr(frame, 0))
    var chosen = data + Int(load_u8(data, 0) & 63)
    if UInt64(Int(chosen)) + 4 > UInt64(frame.data_end):
        return 3
    var found = tables.lookup(0)
    if not found:
        return 1
    ref table = found[]
    table.total += UInt64(chosen[unsafe_offset=3])
    for i in range(4):
        var digit = UInt64(load_u8(data, i)) % 10
        if digit < 10:
            table.digits[digit] += 1
    return 2
