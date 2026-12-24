// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

struct table {
    u64 total, digits[10];
};
MAP(tables, ARRAY, 1, u32, struct table);

SEC("xdp")
int chosen_byte(struct xdp_md *ctx) {
    PACKET;
    if (data + 15 > end)
        return 1;
    u8 *chosen = data + (data[0] & 63);
    if (chosen + 4 > end)
        return 3;
    u32 zero = 0;
    struct table *t = lookup(&tables, &zero);
    if (!t)
        return 1;
#ifdef PLANTED_BUG
    t->total += chosen[2]; // not the last byte that was checked
#else
    t->total += chosen[3];
#endif
    for (int i = 0; i < 4; i++) {
        u64 digit = data[i] % 10;
        // Without the empty assembly clang drops the check.
        __asm__ volatile("" : "+r"(digit));
        if (digit < 10)
            t->digits[digit]++;
    }
    return 2;
}
