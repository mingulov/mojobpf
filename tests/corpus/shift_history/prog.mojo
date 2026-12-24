# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Keep the last eight packet lengths: move every cell one place up, from the
# top down, then store the new length in cell 0.
# Returns 3 when the packet is longer than the oldest one, 2 otherwise.

from mojobpf.maps import ArrayMap
from mojobpf.packet import XdpCtx, packet_len

comptime history = ArrayMap["history", UInt64, 8]


@export
def shift_history(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var length = packet_len(XdpCtx.from_ctx(ctx))
    var action = Int32(2)
    var oldest = history.lookup(7)
    if oldest and length > oldest[]:
        action = 3
    for i in range(7):
        var target = history.lookup(UInt32(7 - i))
        var source = history.lookup(UInt32(6 - i))
        if target and source:
            target[] = source[]
    _ = history.update(0, length)
    return action
