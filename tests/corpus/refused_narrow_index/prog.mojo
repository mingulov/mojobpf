# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Check a number after cutting it to 8 bits. The compiler cuts it once for
# the check and once more for the index, so the kernel does not see that the
# check holds for the index.

from mojobpf.maps import ArrayMap, FixedArray
from mojobpf.packet import XdpCtx, packet_len

comptime tables = ArrayMap["tables", FixedArray[UInt64, 16], 1]


@export
def refused_narrow_index(
    ctx: MutPointer[UInt8, MutAnyOrigin]
) abi("C") -> Int32:
    var table = tables.lookup(0)
    if not table:
        return 1
    var i = UInt8(packet_len(XdpCtx.from_ctx(ctx)) // 40)
    if i < 16:
        table[][i] += 1
    return 2
