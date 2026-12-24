# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Keep 24 numbers of all widths in use at once, across calls of helpers. The
# registers hold ten, so the others go to the stack and come back.
# Each result goes into the digest of its own cell of the map and into the
# return value. Returns 1 for a short frame.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u32_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime results = ArrayMap["results", UInt64, 4]


@inline(.always)
def note(at: UInt32, result: UInt64, mut digest: UInt64):
    var cell = results.lookup(at)
    if cell:
        cell[] = cell[] * 31 + result
    digest = digest * 31 + result


@export
def spilled_numbers(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 48):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var a = UInt64(load_u32_le(data, 4)) << 32 | UInt64(load_u32_le(data, 0))
    var b = UInt64(load_u32_le(data, 12)) << 32 | UInt64(load_u32_le(data, 8))
    var digest = UInt64(0)
    var u8a = load_u8(data, 16)
    var s8a = Int8(load_u8(data, 17))
    var u16a = load_u16_le(data, 18)
    var s16a = Int16(load_u16_le(data, 20))
    var u32a = load_u32_le(data, 22)
    var s32a = Int32(load_u32_le(data, 26))
    var u8b = load_u8(data, 30) * 3
    var s8b = Int8(load_u8(data, 31)) - 100
    var u16b = load_u16_le(data, 32) * 5
    var s16b = Int16(load_u16_le(data, 34)) - 30000
    var u32b = load_u32_le(data, 36) * 7
    var s32b = Int32(load_u32_le(data, 40)) ^ Int32(s16a)
    var c = a * 3 + b
    var d = a ^ b * 5
    var e = Int64(a - b) >> 9
    var f = UInt64(load_u32_le(data, 44)) * UInt64(u32a)
    var g = f ^ c
    var h = Int64(s8a) * Int64(s16b)
    var i = UInt16(a) + u16a
    var j = Int32(b) - s32a
    var k = UInt8(a) ^ u8a
    var smaller = a < b

    # Each call leaves only the numbers that were saved.
    note(0, c ^ UInt64(u8a), digest)
    note(1, UInt64(s8a) + UInt64(u16a) + UInt64(s16a) + UInt64(u32a), digest)
    note(2, UInt64(s32a) ^ UInt64(u8b) ^ UInt64(s8b) ^ d, digest)
    var sum = UInt64(u8a) + UInt64(s8a) * 3 + UInt64(u16a) * 5
    sum += UInt64(s16a) * 7 + UInt64(u32a) * 11 + UInt64(s32a) * 13
    sum += UInt64(u8b) * 17 + UInt64(s8b) * 19 + UInt64(u16b) * 23
    sum += UInt64(s16b) * 29 + UInt64(u32b) * 31 + UInt64(s32b) * 37
    sum += c * 41 + d * 43 + UInt64(e) * 47 + f * 53 + g * 59
    sum += UInt64(h) * 61 + UInt64(i) * 67 + UInt64(j) * 71 + UInt64(k) * 73
    sum += UInt64(smaller) * 79 + a * 83 + b * 89
    note(3, sum, digest)
    return Int32(UInt32(digest ^ digest >> 32))
