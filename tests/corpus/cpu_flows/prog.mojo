# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Struct keys and values in a per-CPU hash map and an LRU hash map: bytes per
# pair of hosts, and the last frame of each source with one port.
# Returns 1 for a short frame, 3 for a new pair of hosts, 2 for a known one.

from mojobpf.maps import LruHashMap, PercpuHashMap
from mojobpf.packet import (
    XdpCtx,
    load_u16_le,
    load_u32_le,
    load_u8,
    packet_addr,
    packet_base,
    packet_len,
    packet_short,
)


@fieldwise_init
struct Hosts(TrivialRegisterPassable):
    var source: UInt32
    var destination: UInt32


@fieldwise_init
struct Client(TrivialRegisterPassable):
    var address: UInt32
    var port: UInt16
    var protocol: UInt16


@fieldwise_init
struct Sum(TrivialRegisterPassable):
    var bytes: Int64
    var packets: UInt32
    var last: UInt32


@fieldwise_init
struct Frame(TrivialRegisterPassable):
    var length: UInt32
    var identification: UInt16
    var time_to_live: UInt8
    var flags: UInt8


comptime sums = PercpuHashMap["sums", Hosts, Sum, 64]
comptime frames = LruHashMap["frames", Client, Frame, 1024]


@export
def cpu_flows(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 38):
        return 1
    var data = packet_base(packet_addr(frame, 0))

    var hosts = Hosts(load_u32_le(data, 26), load_u32_le(data, 30))
    var client = Client(
        hosts.source, load_u16_le(data, 34), UInt16(load_u8(data, 23))
    )
    var length = packet_len(frame)
    var identification = load_u16_le(data, 18)
    _ = frames.update(
        client,
        Frame(UInt32(length), identification, load_u8(data, 22), 0xA5),
    )
    var sum = sums.lookup(hosts)
    if not sum:
        _ = sums.update(hosts, Sum(-Int64(length), 1, 0))
        return 3
    sum[].bytes -= Int64(length)
    sum[].packets += 1
    sum[].last = UInt32(client.port)
    return 2
