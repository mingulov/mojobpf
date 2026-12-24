# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Check an index in a function that is not inlined. The kernel follows the
# call and has to apply what it learns there to the caller's number.
# Returns 1 for a short frame, 3 if the length has no cell, 2 otherwise.

from mojobpf.maps import ArrayMap, FixedArray
from mojobpf.packet import XdpCtx, packet_len, packet_short

comptime tables = ArrayMap["tables", FixedArray[UInt64, 64], 1]


@no_inline
def fits(number: UInt64) -> Bool:
    return number < 64


@export
def checked_in_function(
    ctx: MutPointer[UInt8, MutAnyOrigin]
) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 18):
        return 1
    var length = packet_len(frame)
    var table = tables.lookup(0)
    if not table or not fits(length):
        return 3
    table[][length] += 1
    return 2
