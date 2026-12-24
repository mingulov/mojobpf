# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Refused by the kernel: the test is on the first result, the use is of the
# second.

from mojobpf.maps import HashMap

comptime names = HashMap["names", UInt32, UInt64, 4]
comptime hits = HashMap["hits", UInt32, UInt64, 4]


@export
def refused_wrong_check(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var name = names.lookup(1)
    var hit = hits.lookup(1)
    if name:
        hit[] += 1
    return 2
