# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Check only the upper limit of an Int that could be negative: the kernel
# must refuse the index.

from mojobpf.maps import ArrayMap, FixedArray
from mojobpf.packet import XdpCtx, packet_len

comptime tables = ArrayMap["tables", FixedArray[UInt64, 16], 1]


@export
def refused_signed_index(
    ctx: MutPointer[UInt8, MutAnyOrigin]
) abi("C") -> Int32:
    var table = tables.lookup(0)
    if not table:
        return 1
    var i = Int(packet_len(XdpCtx.from_ctx(ctx))) - 64
    if i < 16:
        table[][i] += 1
    return 2
