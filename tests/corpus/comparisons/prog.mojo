# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Compare two numbers of 64, 32, 16 and 8 bits, unsigned and signed, with each
# other and with constants: as numbers, in conditions, and in min and max.
# Each result goes into the digest of its own cell of the map and into the
# return value. Returns 1 for a short frame.

from mojobpf.maps import ArrayMap
from mojobpf.packet import (
    XdpCtx,
    packet_addr,
    packet_base,
    packet_short,
)

comptime results = ArrayMap["results", UInt64, 40]


@inline(.always)
def note(at: UInt32, result: UInt64, mut digest: UInt64):
    var cell = results.lookup(at)
    if cell:
        cell[] = cell[] * 31 + result
    digest = digest * 31 + result


@inline(.always)
def compare[T: DType](
    first: UInt32, data: MutPointer[UInt8, MutAnyOrigin], mut digest: UInt64
):
    # Read the numbers again each time. Otherwise the kernel follows what
    # every comparison says about them through the rest of the program.
    var a = data.unsafe_bitcast[Scalar[T]]()[unsafe_offset=0]
    var b = (data + 8).unsafe_bitcast[Scalar[T]]()[unsafe_offset=0]
    var bits = UInt64(a < b) | UInt64(a <= b) << 1 | UInt64(a > b) << 2
    bits |= UInt64(a >= b) << 3 | UInt64(a == b) << 4 | UInt64(a != b) << 5
    note(first, bits, digest)

    var path = UInt64(0)
    if a < b:
        path += 1
    if a >= 100:
        path += 2
    if a == 0 or b == 1:
        path += 4
    if b > 7 and b <= 127:
        path += 8
    if not (a > b and a != 2):
        path += 16
    note(first + 1, path, digest)

    comptime least = Scalar[T].MIN
    comptime most = Scalar[T].MAX
    bits = UInt64(a > least) | UInt64(a < most) << 1 | UInt64(b == most) << 2
    bits |= UInt64(a <= least + 1) << 3 | UInt64(b >= most - 1) << 4
    note(first + 2, bits, digest)
    note(first + 3, UInt64(min(a, b)), digest)
    note(first + 4, UInt64(max(a, b)), digest)


@export
def comparisons(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 16):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var digest = UInt64(0)
    compare[DType.uint64](0, data, digest)
    compare[DType.uint32](5, data, digest)
    compare[DType.uint16](10, data, digest)
    compare[DType.uint8](15, data, digest)
    compare[DType.int64](20, data, digest)
    compare[DType.int32](25, data, digest)
    compare[DType.int16](30, data, digest)
    compare[DType.int8](35, data, digest)
    return Int32(UInt32(digest ^ digest >> 32))
