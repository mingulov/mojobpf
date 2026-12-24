# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count the low four bits of each of the first 200 packet bytes, checking
# the packet end in every round. Count the rounds and decide after the
# loop, from their number, whether the packet was long enough.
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
comptime lengths = ArrayMap["lengths", UInt64, 1]


@export
def counted_long_loop(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    var rounds = UInt64(0)
    for i in range(200):
        var byte = packet_addr(frame, UInt64(i))
        if addr_short(byte, frame, 1):
            break
        var count = digits.lookup(UInt32(load_u8(packet_base(byte), 0) & 15))
        if count:
            count[] += 1
        rounds += 1
    _ = lengths.update(0, rounds)
    if rounds < 200:
        return 2
    return 3
