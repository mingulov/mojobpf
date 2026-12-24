// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(balances, HASH, 256, s16, s64);
MAP(quarter, ARRAY, 8, u32, s64);

SEC("xdp")
int signed_balance(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    s16 key = (s16)(data[5] - 4);
    s64 *old = lookup(&balances, &key);
    s64 sum = (s64)length - 200 + (old ? *old : 0);
    update(&balances, &key, &sum, ANY);
#ifdef PLANTED_BUG
    s64 part = sum / 4; // rounds towards zero
#else
    s64 part = sum >> 2;
#endif
    u32 cell = data[5];
    update(&quarter, &cell, &part, ANY);
    return sum < 0 ? 3 : 2;
}
