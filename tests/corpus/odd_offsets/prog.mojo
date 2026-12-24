# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Load and store numbers of every width in the packet, on the stack and in a
# map value. In the packet they stand at odd offsets.
# Each result goes into the digest of its own cell of the map and into the
# return value. Returns 1 for a short frame.

from mojobpf.maps import ArrayMap, FixedArray
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u32_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_short,
)

comptime results = ArrayMap["results", UInt64, 26]


@inline(.always)
def note(at: UInt32, result: UInt64, mut digest: UInt64):
    var cell = results.lookup(at)
    if cell:
        cell[] = cell[] * 31 + result
    digest = digest * 31 + result


@fieldwise_init
struct Fields(TrivialRegisterPassable):
    var long: UInt64
    var signed_long: Int64
    var word: UInt32
    var signed_word: Int32
    var half: UInt16
    var signed_half: Int16
    var byte: UInt8
    var signed_byte: Int8
    var bytes: FixedArray[UInt8, 10]


comptime fields = ArrayMap["fields", Fields, 2]


@inline(.always)
def load[T: DType](
    data: MutPointer[UInt8, MutAnyOrigin], offset: Int
) -> Scalar[T]:
    return (data + offset).unsafe_bitcast[Scalar[T]]()[unsafe_offset=0]


@inline(.always)
def store[T: DType](
    data: MutPointer[UInt8, MutAnyOrigin], offset: Int, value: Scalar[T]
):
    (data + offset).unsafe_bitcast[Scalar[T]]()[unsafe_offset=0] = value


@export
def odd_offsets(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 64):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var a = UInt64(load_u32_le(data, 4)) << 32 | UInt64(load_u32_le(data, 0))
    var b = UInt64(load_u32_le(data, 12)) << 32 | UInt64(load_u32_le(data, 8))
    var digest = UInt64(0)
    note(0, load[DType.uint64](data, 23), digest)
    note(1, UInt64(load[DType.int64](data, 37)), digest)
    note(2, UInt64(load[DType.uint32](data, 19)), digest)
    note(3, UInt64(load[DType.int32](data, 33)), digest)
    note(4, UInt64(load[DType.uint16](data, 17)), digest)
    note(5, UInt64(load[DType.int16](data, 31)), digest)
    note(6, UInt64(load_u8(data, 45)), digest)
    note(7, UInt64(load[DType.int8](data, 47)), digest)
    note(8, UInt64(load_u16_le(data, 49)), digest)
    note(9, UInt64(load_u32_le(data, 51)), digest)

    store(data, 17, UInt16(a))
    store(data, 21, UInt32(b))
    store(data, 27, a ^ b)
    store(data, 25, Int8(b))
    note(10, load[DType.uint64](data, 16), digest)
    note(11, load[DType.uint64](data, 24), digest)
    note(12, load[DType.uint64](data, 32), digest)

    var halves = FixedArray[UInt16, 4](fill=7)
    var words = FixedArray[Int32, 4](fill=-7)
    halves[Int(a & 3)] = UInt16(b)
    words[Int(b & 3)] = Int32(a)
    halves[Int(b & 3)] += 1
    note(13, UInt64(halves[0]) << 16 | UInt64(halves[1]), digest)
    note(14, UInt64(halves[2]) << 16 | UInt64(halves[3]), digest)
    note(15, UInt64(words[Int(a & 3)]), digest)
    note(16, UInt64(words[3]) ^ UInt64(words[1]), digest)

    var found = fields.lookup(UInt32(a & 1))
    if not found:
        return 1
    ref stored = found[]
    note(17, stored.long, digest)
    note(18, UInt64(stored.signed_long >> 1), digest)
    note(19, UInt64(stored.word), digest)
    note(20, UInt64(stored.signed_word), digest)
    note(21, UInt64(stored.half), digest)
    note(22, UInt64(stored.signed_half), digest)
    note(23, UInt64(stored.byte), digest)
    note(24, UInt64(stored.signed_byte), digest)
    note(25, UInt64(stored.bytes[b & 7]), digest)
    stored.long = a
    stored.signed_long = Int64(b)
    stored.word = UInt32(b >> 7)
    stored.signed_word = Int32(b)
    stored.half += UInt16(a)
    stored.signed_half = Int16(a)
    stored.byte = UInt8(b)
    stored.signed_byte -= Int8(a)
    stored.bytes[a & 7] = UInt8(b >> 3)
    stored.bytes[9] ^= UInt8(a)
    return Int32(UInt32(digest ^ digest >> 32))
