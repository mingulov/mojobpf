# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Limit a variable index in the ways that Mojo programs do, one row of the
# table for each. In every one the kernel has to see both bounds.
# Returns 1 for a short frame, 3 for a frame below 30 bytes, 2 otherwise.

from mojobpf.maps import ArrayMap, FixedArray
from mojobpf.packet import XdpCtx, packet_len, packet_short


@fieldwise_init
struct Table(TrivialRegisterPassable):
    var frames: UInt64
    var rows: FixedArray[FixedArray[UInt32, 16], 12]


comptime tables = ArrayMap["tables", Table, 1]


@export
def index_forms(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 15):
        return 1
    var found = tables.lookup(0)
    if not found:
        return 1
    ref table = found[]
    var length = packet_len(frame)
    table.frames += 1

    # The unsigned number itself.
    var rest = length - 14
    if rest < 16:
        table.rows[0][rest] += 1
    table.rows[1][length & 15] += 1

    # Int, whose comparisons are signed, after a division.
    var i = Int(length // 40)
    if i < 16:
        table.rows[2][i] += 1
    table.rows[3][min(Int(length >> 5), 15)] += 1
    if i >= 1 and i <= 16:
        table.rows[4][i - 1] += 1
    var narrow = UInt32(length // 50)
    if narrow < 16:
        table.rows[5][narrow] += 1
    for j in range(min(Int(length // 100), 16)):
        table.rows[6][j] += 1

    # Int of a number that may be negative: both limits.
    var middle = Int(length) - 60
    if 0 <= middle < 16:
        table.rows[7][middle] += 1
    var digit = Int(length % 10)
    if digit < 10:
        table.rows[8][digit] += 1

    # Divisions of an Int.
    var share = Int(length) // 40
    if share < 16:
        table.rows[9][share] += 1
    table.rows[10][Int(length) % 16] += 1
    for j in range(200):
        table.rows[11][j % 16] += 1
    return 3 if rest < 16 else 2
