// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

struct tuple {
    u32 saddr, daddr;
    u16 sport, dport;
    u32 proto;
};
struct counts {
    u64 packets, bytes;
};
MAP(flows, HASH, 1024, struct tuple, struct counts);
MAP(totals, ARRAY, 1, u32, struct counts);

#define COUNT(where)                                                       \
    __sync_fetch_and_add(&(where)->packets, 1);                            \
    __sync_fetch_and_add(&(where)->bytes, length)

SEC("xdp")
int flow_table(struct xdp_md *ctx) {
    PACKET;
    if (data + 38 > end || data[12] != 8 || data[13])
        return 1;
    u32 zero = 0;
    struct counts *all = lookup(&totals, &zero);
    if (!all)
        return 1;
#ifdef PLANTED_BUG
    // Loses the counts that other CPUs add before the write at the end. Most
    // of the program lies in between, so that this does happen.
    u64 packets = *(volatile u64 *)&all->packets;
    u64 bytes = *(volatile u64 *)&all->bytes;
#endif
    struct tuple key = {LOAD32(data + 26), LOAD32(data + 30),
                        LOAD16(data + 34), LOAD16(data + 36), data[23]};
    struct counts none = {}, *flow = lookup(&flows, &key);
    if (!flow) {
        update(&flows, &key, &none, NOEXIST);
        flow = lookup(&flows, &key);
        if (!flow)
            return 1;
    }
    COUNT(flow);
#ifdef PLANTED_BUG
    *(volatile u64 *)&all->packets = packets + 1;
    *(volatile u64 *)&all->bytes = bytes + length;
#else
    COUNT(all);
#endif
    return 2;
}
