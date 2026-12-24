# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Mix a number as many times as the packet has bytes, up to 1023 rounds,
# starting from the previous result.
# Returns 1 for a short frame, else the low 16 bits of the result.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime digest = ArrayMap["digest", UInt64, 1]


@export
def long_loop(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var saved = digest.lookup(0)
    if not saved:
        return 0
    var value = saved[] ^ UInt64(load_u8(data, 0))
    for i in range(Int(packet_len(frame) & 1023)):
        value = (value ^ (value >> 29)) * 0x9E3779B1 + UInt64(i)
    saved[] = value
    return Int32(value & 0xFFFF)
