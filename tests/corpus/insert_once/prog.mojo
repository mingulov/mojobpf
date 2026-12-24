# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Record the length of the first packet of each source address. A later
# insert is refused by the update flag, and its error code is stored.
# Returns 1 for a short frame, 3 for a first packet, 2 for a later one.

from mojobpf.maps import ArrayMap, BPF_NOEXIST, HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u32_le,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime first = HashMap["first", UInt32, UInt64, 256]
comptime last_error = ArrayMap["last_error", Int64, 1]


@export
def insert_once(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var status = first.update(
        load_u32_le(data, 26), packet_len(frame), BPF_NOEXIST
    )
    if status == 0:
        return 3
    _ = last_error.update(0, status)
    return 2
