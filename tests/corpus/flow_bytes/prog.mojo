# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Sum the bytes of each pair of IPv4 addresses, joined into a 64-bit key.
# Returns 1 for a short frame, 3 for a new pair, 2 for a known one.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u32_le,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime flows = HashMap["flows", UInt64, UInt32, 64]


@export
def flow_bytes(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var source = UInt64(load_u32_le(data, 26))
    var destination = UInt64(load_u32_le(data, 30))
    var flow = source << 32 | destination
    var length = UInt32(packet_len(frame))
    var total = flows.lookup(flow)
    if total:
        total[] += length
        return 2
    _ = flows.update(flow, length)
    return 3
