# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count packets by length: below 64, 128, 256 and 512 bytes, and longer.
# The map key comes out of a chain of branches. Returns 2.

from mojobpf.maps import ArrayMap
from mojobpf.packet import XdpCtx, packet_len

comptime buckets = ArrayMap["buckets", UInt32, 5]


@export
def length_histogram(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var length = packet_len(XdpCtx.from_ctx(ctx))
    var bucket = UInt32(4)
    if length < 64:
        bucket = 0
    elif length < 128:
        bucket = 1
    elif length < 256:
        bucket = 2
    elif length < 512:
        bucket = 3
    var count = buckets.lookup(bucket)
    if count:
        count[] += 1
    return 2
