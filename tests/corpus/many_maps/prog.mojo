# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Use nine maps of different kinds and widths in one program and add up the
# results of their updates.
# Returns 1 for a short frame, else the number of refused updates.

from mojobpf.maps import ArrayMap, HashMap, LruHashMap, PercpuArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)

comptime m_u8 = ArrayMap["m_u8", UInt8, 3]
comptime m_i16 = ArrayMap["m_i16", Int16, 5]
comptime m_u32 = ArrayMap["m_u32", UInt32, 7]
comptime m_i64 = ArrayMap["m_i64", Int64, 9]
comptime h_u8 = HashMap["h_u8", UInt8, UInt64, 8]
comptime h_i32 = HashMap["h_i32", Int32, UInt16, 300]
comptime h_i64 = HashMap["h_i64", Int64, Int8, 300]
comptime l_u16 = LruHashMap["l_u16", UInt16, UInt32, 2000]
comptime p_u16 = PercpuArrayMap["p_u16", UInt16, 2]


@export
def many_maps(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 20):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var a = load_u8(data, 0)
    var b = load_u8(data, 5)
    var length = packet_len(frame)
    var refused = Int32(0)
    if m_u8.update(UInt32(b & 3), a) != 0:
        refused += 1
    if m_i16.update(UInt32(b & 7), Int16(a) - 200) != 0:
        refused += 1
    if m_u32.update(UInt32(b & 7), UInt32(length) << 20) != 0:
        refused += 1
    if m_i64.update(UInt32(b), -Int64(length)) != 0:
        refused += 1
    if h_u8.update(a & 15, length << 40) != 0:
        refused += 1
    if h_i32.update(-Int32(a), UInt16(length)) != 0:
        refused += 1
    if h_i64.update(Int64(b) - 3, Int8(a)) != 0:
        refused += 1
    if l_u16.update(UInt16(a) << 8 | UInt16(b), UInt32(length)) != 0:
        refused += 1
    if p_u16.update(UInt32(b & 1), UInt16(a) * 257) != 0:
        refused += 1
    return refused
