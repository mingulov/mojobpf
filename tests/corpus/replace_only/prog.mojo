# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# A SYN creates an entry for its source port. Any other TCP packet may only
# replace an entry that exists.
# Returns 1 for a short frame, 3 for a SYN, 2 for a replaced entry and the
# negative error code for a port without an entry.

from mojobpf.maps import BPF_ANY, BPF_EXIST, HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u32_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime ports = HashMap["ports", UInt16, UInt32, 128]


@export
def replace_only(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 54):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var port = load_u16_le(data, 34)
    var sequence = load_u32_le(data, 38)
    if load_u8(data, 47) & 0x02 != 0:
        _ = ports.update(port, sequence, BPF_ANY)
        return 3
    var status = ports.update(port, sequence, BPF_EXIST)
    if status != 0:
        return Int32(status)
    return 2
