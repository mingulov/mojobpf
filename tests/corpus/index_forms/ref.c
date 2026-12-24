// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

struct table {
    u64 frames;
    u32 rows[12][16];
};
MAP(tables, ARRAY, 1, u32, struct table);

// The empty assembly makes clang check the number that it uses, and not
// another one that it could be computed from.
static inline __attribute__((always_inline)) void count(u32 *row, u64 i) {
    __asm__ volatile("" : "+r"(i));
    if (i < 16)
        row[i]++;
}

SEC("xdp")
int index_forms(struct xdp_md *ctx) {
    PACKET;
    if (data + 15 > end)
        return 1;
    u32 zero = 0;
    struct table *t = lookup(&tables, &zero);
    if (!t)
        return 1;
    t->frames++;
    count(t->rows[0], length - 14);
    count(t->rows[1], length % 16);
    count(t->rows[2], length / 40);
    count(t->rows[3], length / 32 > 15 ? 15 : length / 32);
#ifdef PLANTED_BUG
    count(t->rows[4], length / 40); // not one place lower
#else
    count(t->rows[4], length / 40 - 1);
#endif
    count(t->rows[5], length / 50);
    for (u32 j = 0; j < 16; j++)
        if (length >= (j + 1) * 100)
            t->rows[6][j]++;
    count(t->rows[7], length - 60);
    count(t->rows[8], length % 10);
    count(t->rows[9], length / 40);
    count(t->rows[10], length % 16);
    for (u32 j = 0; j < 200; j++)
        t->rows[11][j & 15]++;
    return length < 30 ? 3 : 2;
}
