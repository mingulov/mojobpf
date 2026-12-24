# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Call a function that is not inlined while other values stay alive, and use
# its result as a map key.
# Returns 1 for a short frame, else the slot combined with a packet byte.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u32_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime slots = ArrayMap["slots", UInt64, 16]


@no_inline
def scatter(value: UInt64, salt: UInt64) -> UInt64:
    var mixed = (value ^ (salt << 7)) * 0x9E3779B97F4A7C15
    return mixed >> 60


@export
def called_function(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var address = UInt64(load_u32_le(data, 26))
    var salt = UInt64(load_u8(data, 0))
    var length = packet_len(frame)
    var slot = scatter(address, salt)
    var total = slots.lookup(UInt32(slot))
    if total:
        total[] += length
    return Int32(slot << 8 | salt)
