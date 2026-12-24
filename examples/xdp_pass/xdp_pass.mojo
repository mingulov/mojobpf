# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Drop a packet if bit 0 of byte 14 is set, without the SDK.
#
# Returns XDP_DROP (1) or XDP_PASS (2); a packet of fewer than 15 bytes
# passes. Shows what the SDK does for you: read `data` and `data_end` from
# the context, check the length and make a packet pointer.

from std.sys import inlined_assembly


@fieldwise_init
struct XdpMd(ImplicitlyCopyable):
    var data: UInt32
    var data_end: UInt32


@export
def xdp_entry(ctx: MutPointer[XdpMd, MutAnyOrigin]) abi("C") -> Int32:
    var words = ctx.unsafe_bitcast[UInt32]()
    var data = words[unsafe_offset=0]
    var data_end = words[unsafe_offset=1]
    if UInt64(data) + 15 > UInt64(data_end):
        return Int32(2)
    # An empty assembly template only gives the number a pointer type, so
    # the kernel sees the same packet pointer that was checked.
    var pkt = inlined_assembly[
        "", MutPointer[UInt8, MutAnyOrigin], constraints="=r,0", has_side_effect=False
    ](Int(data))
    var eth_last = pkt[unsafe_offset=14]
    if (eth_last & 1) == 1:
        return Int32(1)
    return Int32(2)
