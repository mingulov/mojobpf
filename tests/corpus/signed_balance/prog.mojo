# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Keep a signed balance per signed key: add the packet length minus 200.
# Also store a quarter of each balance, rounded down.
# Returns 1 for a short frame, 3 for a negative balance, 2 otherwise.

from mojobpf.maps import ArrayMap, HashMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime balances = HashMap["balances", Int16, Int64, 256]
comptime quarter = ArrayMap["quarter", Int64, 8]


@export
def signed_balance(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var key = Int16(load_u8(data, 5)) - 4
    var balance = Int64(packet_len(frame)) - 200
    var known = balances.lookup(key)
    if known:
        balance += known[]
    _ = balances.update(key, balance)
    _ = quarter.update(UInt32(load_u8(data, 5)), balance >> 2)
    if balance < 0:
        return 3
    return 2
