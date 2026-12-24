// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(table, HASH, 4, u32, u64);
MAP(refused, ARRAY, 1, u32, u64);

SEC("xdp")
int full_table(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u32 key = 1000 + data[5], zero = 0;
    u64 one = 1, *count = lookup(&table, &key);
    if (count) {
        *count += 1;
        return 2;
    }
#ifdef PLANTED_BUG
    update(&table, &key, &one, ANY); // ignores a full table
    return 3;
#endif
    if (!update(&table, &key, &one, ANY))
        return 3;
    count = lookup(&refused, &zero);
    if (count)
        *count += 1;
    return 4;
}
