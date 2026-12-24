// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(cells, ARRAY, 8, u32, u64);

SEC("xdp")
int two_pointers(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u32 i = data[0] % 8, j = data[5] % 8;
    u64 *a = lookup(&cells, &i), *b = lookup(&cells, &j);
    if (!a || !b)
        return 0;
#ifdef PLANTED_BUG
    u64 old = *b; // stale when both are the same cell
    *a += 3;
    *b = 2 * old + *a;
#else
    *a += 3;
    *b = 2 * *b + *a;
#endif
    *a ^= 0x55;
    return i == j ? 3 : 2;
}
