# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Socket filter that drops a packet if bit 0 of byte 14 is set.
#
# Returns 0 to drop and 64 to keep. A packet that is too short is kept.
# A socket filter cannot read packet data through pointers, so the program
# copies the byte with `bpf_skb_load_bytes` and tests the status.

from mojobpf.helpers import bpf_skb_load_bytes
from mojobpf.maps import key_slot


comptime SOCKET_DROP = 0
comptime SOCKET_PASS = 64


@export
def socket_entry(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var slot = key_slot()
    var rc = bpf_skb_load_bytes(ctx, 14, slot, 1)
    if rc != Int64(0):
        return Int32(SOCKET_PASS)
    var word = slot[unsafe_offset=0]
    if (word & 1) == 1:
        return Int32(SOCKET_DROP)
    return Int32(SOCKET_PASS)
