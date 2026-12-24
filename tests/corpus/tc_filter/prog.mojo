# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Traffic control program: drop TCP packets to port 23 or 2323 and ICMP
# packets over 200 bytes, count each decision.
# Returns 0 to accept and 2 to drop.

from mojobpf.maps import ArrayMap
from mojobpf.packet import load_u16_le, load_u8, packet_base

comptime decisions = ArrayMap["decisions", UInt64, 3]


@export
def tc_filter(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var words = ctx.unsafe_bitcast[UInt32]()
    var start = UInt64(words[unsafe_offset=19])
    var end = UInt64(words[unsafe_offset=20])
    var decision = UInt32(0)
    if start + 54 <= end:
        var data = packet_base(start)
        var protocol = load_u8(data, 23)
        var port = load_u16_le(data, 36)
        var telnet = port == 0x1700 or port == 0x1309
        var large = end - start > 200
        if (protocol == 6 and telnet) or (protocol == 1 and large):
            decision = 2
        else:
            decision = 1
    var count = decisions.lookup(decision)
    if count:
        count[] += 1
    if decision == 2:
        return 2
    return 0
