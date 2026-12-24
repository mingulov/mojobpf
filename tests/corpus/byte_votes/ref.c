// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(winners, ARRAY, 8, u32, u64);

SEC("xdp")
int byte_votes(struct xdp_md *ctx) {
    PACKET;
    if (data + 40 > end)
        return 1;
    // Eight counters of eight bits in one number.
    u64 votes = 0;
    for (int i = 24; i < 40; i++)
        votes += 1ULL << (data[i] % 8 * 8);
    u32 best = 0;
    u8 most = votes;
    for (u32 number = 1; number < 8; number++) {
        u8 count = votes >> (number * 8);
#ifdef PLANTED_BUG
        if (count >= most) { // the last of equals, not the first
#else
        if (count > most) {
#endif
            most = count;
            best = number;
        }
    }
    u64 *wins = lookup(&winners, &best);
    if (wins)
        ++*wins;
    return most > 4 ? 3 : 2;
}
