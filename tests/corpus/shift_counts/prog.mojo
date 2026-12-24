# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Shift numbers of 64, 32, 16 and 8 bits by constant and variable counts. Mojo
# does not define a count of the width or more; the build uses its low bits, as
# BPF does.
# Each result goes into the digest of its own cell of the map and into the
# return value. Returns 1 for a short frame.

from std.sys import bit_width_of

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    load_u32_le,
    packet_addr,
    packet_base,
    packet_short,
)

comptime results = ArrayMap["results", UInt64, 56]


@inline(.always)
def note(at: UInt32, result: UInt64, mut digest: UInt64):
    var cell = results.lookup(at)
    if cell:
        cell[] = cell[] * 31 + result
    digest = digest * 31 + result


@inline(.always)
def shift[T: DType, S: DType](
    first: UInt32, a: Scalar[T], b: Scalar[T], mut digest: UInt64
):
    comptime last = Scalar[T](bit_width_of[T]() - 1)
    var s = Scalar[S](a)
    note(first, UInt64(a << (b & last)), digest)
    note(first + 1, UInt64(a >> (b & last)), digest)
    note(first + 2, UInt64(s >> Scalar[S](b & last)), digest)
    note(first + 3, UInt64(a << b), digest)
    note(first + 4, UInt64(a >> b), digest)
    note(first + 5, UInt64(s >> Scalar[S](b)), digest)
    note(first + 6, UInt64(a << 3), digest)
    note(first + 7, UInt64(a >> 5), digest)
    note(first + 8, UInt64(s >> 5), digest)
    note(first + 9, UInt64(a >> last), digest)
    note(first + 10, UInt64(s >> Scalar[S](last)), digest)
    note(first + 11, UInt64(Scalar[T](1) << (b & last)), digest)
    note(first + 12, UInt64(s << Scalar[S](b & last)), digest)
    note(first + 13, UInt64(s << 3), digest)


@export
def shift_counts(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 16):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var a = UInt64(load_u32_le(data, 4)) << 32 | UInt64(load_u32_le(data, 0))
    var b = UInt64(load_u32_le(data, 12)) << 32 | UInt64(load_u32_le(data, 8))
    var digest = UInt64(0)
    shift[S=DType.int64](0, a, b, digest)
    shift[S=DType.int32](14, UInt32(a), UInt32(b), digest)
    shift[S=DType.int16](28, UInt16(a), UInt16(b), digest)
    shift[S=DType.int8](42, UInt8(a), UInt8(b), digest)
    return Int32(UInt32(digest ^ digest >> 32))
