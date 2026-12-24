# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count, reverse, rotate and swap the bits and bytes of numbers of every width.
# Each result goes into the digest of its own cell of the map and into the
# return value. Returns 1 for a short frame.

from std.bit import (
    bit_reverse,
    bit_width,
    byte_swap,
    count_leading_zeros,
    count_trailing_zeros,
    pop_count,
    rotate_bits_left,
    rotate_bits_right,
)
from std.sys import bit_width_of

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u32_le,
    packet_addr,
    packet_base,
    packet_short,
)
from mojobpf.parse import load_u16_be

comptime results = ArrayMap["results", UInt64, 40]


@inline(.always)
def note(at: UInt32, result: UInt64, mut digest: UInt64):
    var cell = results.lookup(at)
    if cell:
        cell[] = cell[] * 31 + result
    digest = digest * 31 + result


@inline(.always)
def count[T: DType](
    first: UInt32, a: Scalar[T], b: Scalar[T], mut digest: UInt64
):
    comptime last = Scalar[T](bit_width_of[T]() - 1)
    note(first, UInt64(count_leading_zeros(a)), digest)
    note(first + 1, UInt64(count_trailing_zeros(a)), digest)
    note(first + 2, UInt64(pop_count(a)), digest)
    note(first + 3, UInt64(bit_reverse(a)), digest)
    note(first + 4, UInt64(a << (b & last) | a >> (-b & last)), digest)
    note(first + 5, UInt64(bit_width(a)), digest)


@export
def bit_operations(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 16):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var a = UInt64(load_u32_le(data, 4)) << 32 | UInt64(load_u32_le(data, 0))
    var b = UInt64(load_u32_le(data, 12)) << 32 | UInt64(load_u32_le(data, 8))
    var digest = UInt64(0)
    count(0, a, b, digest)
    count(6, UInt32(a), UInt32(b), digest)
    count(12, UInt16(a), UInt16(b), digest)
    count(18, UInt8(a), UInt8(b), digest)
    note(24, rotate_bits_left[5](a), digest)
    note(25, UInt64(rotate_bits_left[5](UInt32(a))), digest)
    note(26, UInt64(rotate_bits_left[5](UInt16(a))), digest)
    note(27, UInt64(rotate_bits_left[5](UInt8(a))), digest)
    note(28, rotate_bits_right[3](a), digest)
    note(29, UInt64(rotate_bits_right[3](UInt32(a))), digest)
    note(30, UInt64(rotate_bits_right[3](UInt16(a))), digest)
    note(31, UInt64(rotate_bits_right[3](UInt8(a))), digest)
    note(32, byte_swap(a), digest)
    note(33, UInt64(byte_swap(UInt32(a))), digest)
    note(34, UInt64(byte_swap(UInt16(a))), digest)
    note(35, UInt64(byte_swap(Int32(a))), digest)
    note(36, UInt64(byte_swap(Int16(a))), digest)
    note(37, UInt64(load_u16_be(data, 1)), digest)
    note(38, UInt64(byte_swap(load_u32_le(data, 3)) + 1), digest)
    note(39, UInt64(byte_swap(UInt32(b)) < byte_swap(UInt32(a))), digest)
    return Int32(UInt32(digest ^ digest >> 32))
