# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Verify the IPv4 header checksum: add ten 16-bit words in a loop and fold
# the carries.
# Returns 1 for a short frame, 2 for anything but a plain IPv4 header, 3
# for a valid checksum, 4 for a wrong one.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime results = ArrayMap["results", UInt64, 2]


@export
def ip_checksum(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    if load_u16_le(data, 12) != 0x0008 or load_u8(data, 14) != 0x45:
        return 2
    var total = UInt32(0)
    for i in range(10):
        total += UInt32(load_u16_le(data, 14 + 2 * i))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    var wrong = UInt32(1) if total != 0xFFFF else UInt32(0)
    var count = results.lookup(wrong)
    if count:
        count[] += 1
    return Int32(3 + wrong)
