# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# socket.mojo with `== 0` for `== 1`: drops when the bit is clear.
# The tests use it to check that they see a change of behavior.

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
    if (word & 1) == 0:
        return Int32(SOCKET_DROP)
    return Int32(SOCKET_PASS)
