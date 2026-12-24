# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count the low three bits of the 12 address bytes in a small array on the
# stack, and count in a map which of the eight numbers was the most frequent.
# Returns 1 for a short frame, 3 if a number came up five times or more,
# 2 otherwise.

from mojobpf.maps import ArrayMap, FixedArray
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime winners = ArrayMap["winners", UInt64, 8]


@export
def byte_votes(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 16):
        return 1
    var data = packet_base(packet_addr(frame, 0))
    var votes = FixedArray[UInt8, 8](fill=0)
    for i in range(12):
        votes[Int(load_u8(data, i) & 7)] += 1

    var best = 0
    for number in range(1, len(votes)):
        if votes[number] > votes[best & 7]:
            best = number
    var wins = winners.lookup(UInt32(best))
    if wins:
        wins[] += 1
    return 3 if votes[best & 7] >= 5 else 2
