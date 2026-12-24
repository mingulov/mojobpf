// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(buckets, ARRAY, 5, u32, u32);

SEC("xdp")
int length_histogram(struct xdp_md *ctx) {
    PACKET;
    u32 key = 0;
#ifdef PLANTED_BUG
    for (u64 limit = 64; key < 4 && length > limit; limit *= 2)
#else
    for (u64 limit = 64; key < 4 && length >= limit; limit *= 2)
#endif
        key++;
    u32 *count = lookup(&buckets, &key);
    if (count)
        ++*count;
    return 2;
}
