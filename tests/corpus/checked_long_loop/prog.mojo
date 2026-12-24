# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count the low four bits of each of the first 200 packet bytes and add
# up these bytes, checking the packet end in every round.
# Returns 2 when the packet ends before the last round, 3 otherwise.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    addr_short,
    load_u8,
    packet_addr,
    packet_base,
)

comptime digits = ArrayMap["digits", UInt64, 16]
comptime sums = ArrayMap["sums", UInt64, 4]


@export
def checked_long_loop(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    var total = UInt64(0)
    var result = Int32(3)
    for i in range(200):
        var byte = packet_addr(frame, UInt64(i))
        if addr_short(byte, frame, 1):
            result = 2
            break
        var value = load_u8(packet_base(byte), 0)
        total += UInt64(value)
        var count = digits.lookup(UInt32(value & 15))
        if count:
            count[] += 1
    var sum = sums.lookup(UInt32(result))
    if sum:
        sum[] += total
    return result
