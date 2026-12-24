# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Calculate with two unsigned numbers of 64, 32, 16 and 8 bits, and with one
# number and a constant. Dividing by 0 gives 0, for // and for %.
# Each result goes into the digest of its own cell of the map and into the
# return value. Returns 1 for a short frame.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u32_le,
    packet_addr,
    packet_base,
    packet_short,
)

comptime results = ArrayMap["results", UInt64, 64]


@inline(.always)
def note(at: UInt32, result: UInt64, mut digest: UInt64):
    var cell = results.lookup(at)
    if cell:
        cell[] = cell[] * 31 + result
    digest = digest * 31 + result


@inline(.always)
def calculate[T: DType](
    first: UInt32, a: Scalar[T], b: Scalar[T], mut digest: UInt64
):
    note(first, UInt64(a + b), digest)
    note(first + 1, UInt64(a - b), digest)
    note(first + 2, UInt64(a * b), digest)
    note(first + 3, UInt64(a // b), digest)
    note(first + 4, UInt64(a % b), digest)
    note(first + 5, UInt64(a & b), digest)
    note(first + 6, UInt64(a | b), digest)
    note(first + 7, UInt64(a ^ b), digest)
    note(first + 8, UInt64(-a), digest)
    note(first + 9, UInt64(~a), digest)
    note(first + 10, UInt64(a * 100 + 77), digest)
    note(first + 11, UInt64(5 - a), digest)
    note(first + 12, UInt64(a // 7), digest)
    note(first + 13, UInt64(a % 10), digest)
    note(first + 14, UInt64(200 // b), digest)
    note(first + 15, UInt64((a ^ 85) & 60 | 3), digest)



@export
def unsigned_numbers(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 16):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var a = UInt64(load_u32_le(data, 4)) << 32 | UInt64(load_u32_le(data, 0))
    var b = UInt64(load_u32_le(data, 12)) << 32 | UInt64(load_u32_le(data, 8))
    var digest = UInt64(0)
    calculate(0, a, b, digest)
    calculate(16, UInt32(a), UInt32(b), digest)
    calculate(32, UInt16(a), UInt16(b), digest)
    calculate(48, UInt8(a), UInt8(b), digest)
    return Int32(UInt32(digest ^ digest >> 32))
