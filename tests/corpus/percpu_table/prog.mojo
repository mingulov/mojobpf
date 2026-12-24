# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Sum signed amounts per port in a per-CPU hash map; drop an entry when its
# sum leaves the range from -300 to 300.
# Returns 1 for a short frame, 3 for a new entry, 4 for a dropped one, 2
# otherwise.

from mojobpf.maps import BPF_NOEXIST, PercpuHashMap
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime sums = PercpuHashMap["sums", UInt16, Int32, 64]


@export
def percpu_table(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 38):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var port = load_u16_le(data, 36)
    var amount = Int32(load_u8(data, 0)) - 128
    var sum = sums.lookup(port)
    if not sum:
        _ = sums.update(port, amount, BPF_NOEXIST)
        return 3
    sum[] += amount
    if sum[] < -300 or sum[] > 300:
        _ = sums.delete(port)
        return 4
    return 2
