# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Follow a connection state per address byte: a SYN opens it (1), an ACK
# establishes it (2), a FIN or RST in any open state closes it (0).
# Returns 1 for a short frame, 10 plus the new state after a transition,
# and 4 for a packet that does not fit the current state.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime states = ArrayMap["states", UInt32, 8]


@export
def state_machine(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 54):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var flags = load_u8(data, 47)
    var state = states.lookup(UInt32(load_u8(data, 5) & 7))
    if not state:
        return 0
    var next = UInt32(3)
    if state[] == 0:
        if flags & 0x02 != 0:
            next = 1
    elif flags & 0x05 != 0:
        next = 0
    elif state[] == 1 and flags & 0x10 != 0:
        next = 2
    if next == 3:
        return 4
    state[] = next
    return Int32(10 + next)
