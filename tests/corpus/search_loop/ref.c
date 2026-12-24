// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(listed, HASH, 64, u8, u32);

SEC("xdp")
int search_loop(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    int found = -1;
    for (int i = 0; i < 12; i++) {
        u32 *hits = lookup(&listed, data + i);
        if (hits) {
            *hits += 1;
            found = i;
#ifndef PLANTED_BUG // goes on after a hit
            break;
#endif
        }
    }
    if (found >= 0)
        return 10 + found;
    u32 one = 1;
    update(&listed, data + 11, &one, ANY);
    return 2;
}
