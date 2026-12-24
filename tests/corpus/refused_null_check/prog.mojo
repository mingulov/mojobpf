# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Refused by the kernel: the lookup result is used without a test.

from mojobpf.maps import HashMap

comptime hits = HashMap["hits", UInt32, UInt64, 4]


@export
def refused_null_check(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    hits.lookup(0)[] += 1
    return 2
