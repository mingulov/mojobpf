// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(results, ARRAY, 40, u32, u64);

static __attribute__((always_inline)) void note(u32 at, u64 result,
                                                u64 *digest) {
    u64 *cell = lookup(&results, &at);
    if (cell)
        *cell = *cell * 31 + result;
    *digest = *digest * 31 + result;
}

#ifdef PLANTED_BUG
#define LEAST(T, most) (-(most)) // forgets the smallest number
#else
#define LEAST(T, most) (-(most) - 1)
#endif

#define COMPARE(first, T, least, most)                                     \
    {                                                                      \
        T x = *(T *)data, y = *(T *)(data + 8);                                                  \
        u64 order = x < y ? 0x23 : x == y ? 0x1a : 0x2c;                   \
        note(first, order, &digest);                                       \
        note(first + 1,                                                    \
             (x < y) + (x >= 100 ? 2 : 0) + (!x || y == 1 ? 4 : 0) +       \
                 (y > 7 && y <= 127 ? 8 : 0) +                             \
                 (x <= y || x == 2 ? 16 : 0),                              \
             &digest);                                                     \
        note(first + 2,                                                    \
             (x != (T)(least)) + (x != (T)(most)) * 2 +                    \
                 (y == (T)(most)) * 4 +                                    \
                 (x == (T)(least) || x == (T)((least) + 1)) * 8 +          \
                 (y == (T)(most) || y == (T)((most) - 1)) * 16,            \
             &digest);                                                     \
        note(first + 3, x < y ? x : y, &digest);                           \
        note(first + 4, x < y ? y : x, &digest);                           \
    }

SEC("xdp")
int comparisons(struct xdp_md *ctx) {
    PACKET;
    if (length < 16 || data + 16 > end)
        return 1;
    u64 digest = 0;
    COMPARE(0, u64, 0, ~0ull);
    COMPARE(5, u32, 0, 0xffffffff);
    COMPARE(10, u16, 0, 0xffff);
    COMPARE(15, u8, 0, 0xff);
    COMPARE(20, s64, LEAST(s64, 0x7fffffffffffffff), 0x7fffffffffffffff);
    COMPARE(25, s32, LEAST(s32, 0x7fffffffll), 0x7fffffff);
    COMPARE(30, s16, LEAST(s16, 0x7fff), 0x7fff);
    COMPARE(35, s8, LEAST(s8, 0x7f), 0x7f);
    return digest ^ digest >> 32;
}
