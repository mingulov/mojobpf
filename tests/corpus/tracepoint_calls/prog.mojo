# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count the getpid calls of one watched process, whose id userspace stores
# in a map, and split them into odd and even calls.

from mojobpf.events import bpf_get_current_pid_tgid
from mojobpf.maps import ArrayMap, HashMap

comptime watched = ArrayMap["watched", UInt32, 1]
comptime calls = HashMap["calls", UInt32, UInt64, 16]
comptime halves = ArrayMap["halves", UInt32, 2]


@export
def tracepoint_calls(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var process = UInt32(bpf_get_current_pid_tgid() >> 32)
    var target = watched.lookup(0)
    if not target or target[] != process:
        return 0
    var number = UInt64(1)
    var count = calls.lookup(process)
    if count:
        count[] += 1
        number = count[]
    else:
        _ = calls.update(process, 1)
    var half = halves.lookup(UInt32(number & 1))
    if half:
        half[] += 1
    return 0
