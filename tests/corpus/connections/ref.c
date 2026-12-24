// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(open, HASH, 512, u64, u64);

SEC("xdp")
int connections(struct xdp_md *ctx) {
    PACKET;
    if (data + 54 > end)
        return 1;
    u64 key = LOAD32(data + 34) | (u64)LOAD32(data + 26) << 32, one = 1;
    u8 flags = data[47];
    if (flags & 2) {
        update(&open, &key, &one, ANY);
        return 3;
    }
#ifdef PLANTED_BUG
    if (flags & 1) // forgets RST
#else
    if (flags & (1 | 4))
#endif
        return delete(&open, &key) ? 5 : 4;
    u64 *count = lookup(&open, &key);
    if (!count)
        return 6;
    *count += 1;
    return 2;
}
