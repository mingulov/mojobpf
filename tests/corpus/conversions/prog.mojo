# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Convert numbers of every width and sign to every other one, also in two steps,
# and calculate with Bool.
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
def convert[T: DType](first: UInt32, a: UInt64, mut digest: UInt64):
    var x = Scalar[T](a)
    note(first, UInt64(x), digest)
    note(first + 1, UInt64(Int64(x)) + 1, digest)
    note(first + 2, UInt64(UInt32(x)), digest)
    note(first + 3, UInt64(Int32(x)), digest)
    note(first + 4, UInt64(UInt16(x)), digest)
    note(first + 5, UInt64(Int16(x)), digest)
    note(first + 6, UInt64(UInt8(x)), digest)
    note(first + 7, UInt64(Int8(x)), digest)
    note(first + 8, UInt64(UInt32(Int16(x))), digest)
    note(first + 9, UInt64(Int(x)) + UInt64(UInt16(Int8(x))), digest)



@export
def conversions(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 16):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var a = UInt64(load_u32_le(data, 4)) << 32 | UInt64(load_u32_le(data, 0))
    var b = UInt64(load_u32_le(data, 12)) << 32 | UInt64(load_u32_le(data, 8))
    var digest = UInt64(0)
    convert[DType.uint64](0, a, digest)
    convert[DType.int64](10, a, digest)
    convert[DType.uint32](20, a, digest)
    convert[DType.int32](30, a, digest)
    convert[DType.uint16](40, a, digest)
    convert[DType.int16](50, a, digest)
    convert[DType.uint8](60, a, digest)
    convert[DType.int8](70, a, digest)
    var less = a < b
    var below = Int64(a) < Int64(b)
    note(80, UInt64(less) + UInt64(Int(below)) * 2, digest)
    note(81, UInt64(less ^ below) + UInt64(less & below) * 2, digest)
    note(82, UInt64(UInt8(less | below) + UInt8(not less)), digest)
    note(83, UInt64(a != 0) - UInt64(Bool(b)), digest)
    return Int32(UInt32(digest ^ digest >> 32))
