# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# xdp_pass.mojo with `== 0` for `== 1`: drops when the bit is clear.
# The tests use it to check that they see a change of behavior.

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
    if (eth_last & 1) == 0:
        return Int32(1)
    return Int32(2)
