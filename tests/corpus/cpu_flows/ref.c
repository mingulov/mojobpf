// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

struct client {
    u32 address;
    u16 port, proto;
};
struct sum {
    s64 bytes;
    u32 packets, last;
};
struct frame {
    u32 length;
    u16 id;
    u8 ttl, mark;
};
struct hosts {
    u32 from, to;
};
MAP(sums, PERCPU_HASH, 64, struct hosts, struct sum);
MAP(frames, LRU_HASH, 1024, struct client, struct frame);

SEC("xdp")
int cpu_flows(struct xdp_md *ctx) {
    PACKET;
    if (data + 38 > end)
        return 1;
    struct hosts pair = {LOAD32(data + 26), LOAD32(data + 30)};
#ifdef PLANTED_BUG
    struct client who = {pair.to, LOAD16(data + 34), data[23]};
#else
    struct client who = {pair.from, LOAD16(data + 34), data[23]};
#endif
    struct frame now = {length, LOAD16(data + 18), data[22], 0xA5};
    update(&frames, &who, &now, ANY);

    struct sum *sum = lookup(&sums, &pair);
    if (!sum) {
        struct sum first = {-(s64)length, 1, 0};
        update(&sums, &pair, &first, ANY);
        return 3;
    }
    sum->bytes -= length;
    sum->packets++;
    sum->last = who.port;
    return 2;
}
