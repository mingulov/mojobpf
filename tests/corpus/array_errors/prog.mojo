# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Do something that an array refuses, chosen by the packet, and return the
# kernel's error code: a key past the end, an insert, a delete, an unknown
# flag. The fifth choice is a valid update and returns 0.
# Returns 1 for a short frame.

from mojobpf.maps import ArrayMap, BPF_NOEXIST
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime cells = ArrayMap["cells", UInt64, 4]


@export
def array_errors(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var choice = load_u8(data, 1) % 5
    var length = packet_len(frame)
    var status = Int64(0)
    if choice == 0:
        status = cells.update(UInt32(load_u8(data, 2)) + 4, length)
    elif choice == 1:
        status = cells.update(1, length, BPF_NOEXIST)
    elif choice == 2:
        status = cells.delete(2)
    elif choice == 3:
        status = cells.update(3, length, 3)
    else:
        status = cells.update(0, length)
    return Int32(status)
