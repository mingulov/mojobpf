# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Keep eleven values alive across a lookup, an update and a delete, then mix
# them all into the return value. More than the registers can hold.
# Returns 1 for a short frame.

from mojobpf.maps import HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime seen = HashMap["seen", UInt32, UInt64, 5]


@export
def many_live_values(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var key = UInt32(load_u8(data, 5))
    var a = UInt32(load_u8(data, 0))
    var b = UInt32(load_u8(data, 1))
    var c = UInt32(load_u8(data, 2))
    var d = UInt32(load_u8(data, 3))
    var e = UInt32(load_u8(data, 4))
    var f = UInt32(load_u8(data, 6))
    var g = UInt32(load_u8(data, 7))
    var h = UInt32(load_u8(data, 8))
    var i = UInt32(load_u8(data, 9))
    var length = packet_len(frame)
    var status = Int64(0)
    var hit = seen.lookup(key)
    if hit:
        if hit[] >= 3:
            status = seen.delete(key)
        else:
            hit[] += 1
    else:
        status = seen.update(key, 1)
    var mix = (a * 3 + b) ^ (c * 5 + d) ^ (e * 7 + f) ^ (g * 11 + h)
    mix = (mix ^ i) * 13 + UInt32(length) + key
    if status != 0:
        mix += 1000000
    return Int32(mix)
