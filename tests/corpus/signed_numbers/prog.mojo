# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Calculate with two signed numbers of 64, 32, 16 and 8 bits, and with one
# number and a constant. BPF v3 divides only unsigned numbers; the build makes the
# signed divisions of them. "//" and "%" round down, "/" rounds toward zero.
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

comptime results = ArrayMap["results", UInt64, 84]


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
    note(first + 3, UInt64(-a), digest)
    note(first + 4, UInt64(~a), digest)
    note(first + 5, UInt64(abs(a)), digest)
    note(first + 6, UInt64(min(a, b)), digest)
    note(first + 7, UInt64(max(a, b)), digest)
    note(first + 8, UInt64(min(max(a, -100), 100)), digest)
    note(first + 9, UInt64(a * -7 + 3), digest)
    note(first + 10, UInt64(a - 100), digest)
    note(first + 11, UInt64(a >> 3), digest)
    note(first + 12, UInt64(a & 7), digest)
    note(first + 13, UInt64(a // b), digest)
    note(first + 14, UInt64(a if a > b else -b), digest)
    note(first + 15, UInt64((a ^ b) & -4), digest)
    note(first + 16, UInt64(a % b), digest)
    note(first + 17, UInt64(a // 10), digest)
    note(first + 18, UInt64(a % 10), digest)
    note(first + 19, UInt64(a / 8), digest)
    note(first + 20, UInt64(a // -7), digest)


@export
def signed_numbers(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 16):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var a = UInt64(load_u32_le(data, 4)) << 32 | UInt64(load_u32_le(data, 0))
    var b = UInt64(load_u32_le(data, 12)) << 32 | UInt64(load_u32_le(data, 8))
    var digest = UInt64(0)
    calculate(0, Int64(a), Int64(b), digest)
    calculate(21, Int32(a), Int32(b), digest)
    calculate(42, Int16(a), Int16(b), digest)
    calculate(63, Int8(a), Int8(b), digest)
    return Int32(UInt32(digest ^ digest >> 32))
