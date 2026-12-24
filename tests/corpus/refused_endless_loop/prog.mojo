# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Refused by the kernel: nothing bounds the wait for the clock.

from mojobpf.events import bpf_ktime_get_ns
from mojobpf.maps import ArrayMap

comptime waits = ArrayMap["waits", UInt64, 1]


@export
def refused_endless_loop(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    while bpf_ktime_get_ns() & 0xFFFF != 0:
        pass
    _ = waits.update(0, 1)
    return 2
