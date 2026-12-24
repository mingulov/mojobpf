// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(ports, ARRAY, 1024, u32, u64);

SEC("xdp")
int bitmap(struct xdp_md *ctx) {
    PACKET;
    if (data + 38 > end)
        return 1;
    u32 port = data[34] * 256 + data[35], key = port / 64;
#ifdef PLANTED_BUG
    u64 mask = 1ULL << (port % 32);
#else
    u64 mask = 1ULL << (port % 64);
#endif
    u64 *word = lookup(&ports, &key);
    if (!word)
        return 0;
    if (*word & mask)
        return 2;
    *word |= mask;
    return 3;
}
