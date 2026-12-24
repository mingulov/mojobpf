// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(recent, LRU_HASH, 4096, u32, u64);

SEC("xdp")
int lru_counters(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    u32 address = LOAD32(data + 30);
#ifdef PLANTED_BUG
    u64 one = 0; // the first packet is not counted
#else
    u64 one = 1;
#endif
    u64 *count = lookup(&recent, &address);
    if (!count) {
        update(&recent, &address, &one, ANY);
        return 3;
    }
    *count += 1;
    return 2;
}
