# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# TC classifier that drops a packet if bit 0 of byte 14 is set.
#
# Returns TC_ACT_SHOT (2) or TC_ACT_OK (0); a packet of fewer than 15 bytes
# passes. Shows reading `data` and `data_end` of `__sk_buff` (32-bit words
# 19 and 20) and checking the length before the read.

from mojobpf.packet import load_u8, packet_base


comptime TC_ACT_OK = 0
comptime TC_ACT_SHOT = 2


@export
def tc_entry(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var words = ctx.unsafe_bitcast[UInt32]()
    var data = words[unsafe_offset=19]
    var data_end = words[unsafe_offset=20]
    if UInt64(data) + 15 > UInt64(data_end):
        return Int32(TC_ACT_OK)
    var base = packet_base(UInt64(data))
    var eth_last = load_u8(base, 14)
    if (eth_last & 1) == 1:
        return Int32(TC_ACT_SHOT)
    return Int32(TC_ACT_OK)
