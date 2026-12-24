// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

struct spread {
    u64 packets;
    u32 cells[16];
    u16 recent[4];
};
MAP(spreads, HASH, 16, u32, struct spread);

SEC("xdp")
int size_spread(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    u32 protocol = data[23];
    struct spread *seen = lookup(&spreads, &protocol);
    if (!seen) {
        struct spread first = {.packets = 1, .recent = {length}};
        update(&spreads, &protocol, &first, ANY);
        return 3;
    }
    int known = seen->recent[0] == length || seen->recent[1] == length ||
                seen->recent[2] == length || seen->recent[3] == length;
#ifdef PLANTED_BUG
    seen->recent[(seen->packets + 1) % 4] = length; // one place too far
#else
    seen->recent[seen->packets % 4] = length;
#endif
    seen->packets++;
    if (length < 16 * 40)
        __sync_fetch_and_add(&seen->cells[length / 40], 1);
    return known ? 4 : 2;
}
