# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Remember a class (0 to 15) for each last source address byte and count
# packets of the classes 0 to 7. A value read from one map is the key of
# the other, and may be out of its range.
# Returns 1 for a short frame, 3 when counted, 4 for a class out of range.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime class_of = ArrayMap["class_of", UInt32, 256]
comptime classes = ArrayMap["classes", UInt64, 8]


@export
def value_as_key(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var host = UInt32(load_u8(data, 29))
    var action = Int32(4)
    var known = class_of.lookup(host)
    if known:
        var count = classes.lookup(known[])
        if count:
            count[] += 1
            action = 3
    _ = class_of.update(host, UInt32(load_u8(data, 1) & 15))
    return action
