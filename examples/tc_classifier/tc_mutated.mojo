# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# tc.mojo with `== 0` for `== 1`: drops when the bit is clear.
# The tests use it to check that they see a change of behavior.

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
    if (eth_last & 1) == 0:
        return Int32(TC_ACT_SHOT)
    return Int32(TC_ACT_OK)
