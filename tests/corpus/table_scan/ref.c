// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(cells, ARRAY, 300, u32, u32);
MAP(total, ARRAY, 1, u32, u64);

SEC("xdp")
int table_scan(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u32 key = data[0] + 8 * data[5], value = length, zero = 0;
    u64 sum = 0;
    update(&cells, &key, &value, ANY);
#ifdef PLANTED_BUG
    for (u32 i = 0; i < 256; i++) {
#else
    for (u32 i = 0; i < 300; i++) {
#endif
        u32 at = i, *cell = lookup(&cells, &at);
        if (cell)
            sum += *cell;
    }
    update(&total, &zero, &sum, ANY);
    return sum % 2 ? 3 : 2;
}
