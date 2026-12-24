// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(odd, HASH, 64, u32, u64);
MAP(even, HASH, 64, u32, u64);

SEC("xdp")
int either_map(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u32 key = data[5];
    u64 one = 1, *count;
    if (length % 2) {
        count = lookup(&odd, &key);
        if (!count) {
            update(&odd, &key, &one, ANY);
            return 3;
        }
    } else {
        count = lookup(&even, &key);
        if (!count) {
#ifdef PLANTED_BUG
            update(&odd, &key, &one, ANY);
#else
            update(&even, &key, &one, ANY);
#endif
            return 3;
        }
    }
    *count += 1;
    return 2;
}
