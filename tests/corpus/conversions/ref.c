// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(results, ARRAY, 84, u32, u64);

static __attribute__((always_inline)) void note(u32 at, u64 result,
                                                u64 *digest) {
    u64 *cell = lookup(&results, &at);
    if (cell)
        *cell = *cell * 31 + result;
    *digest = *digest * 31 + result;
}

#define CONVERT(first, T)                                                  \
    {                                                                      \
        T x = a;                                                           \
        note(first, x, &digest);                                           \
        note(first + 1, (u64)(s64)x + 1, &digest);                         \
        note(first + 2, (u32)x, &digest);                                  \
        note(first + 3, (s32)x, &digest);                                  \
        note(first + 4, (u16)x, &digest);                                  \
        note(first + 5, (s16)x, &digest);                                  \
        note(first + 6, (u8)x, &digest);                                   \
        note(first + 7, (s8)x, &digest);                                   \
        note(first + 8, (u32)(s16)x, &digest);                             \
        note(first + 9, (u64)x + (u16)(s8)x, &digest);                     \
    }

SEC("xdp")
int conversions(struct xdp_md *ctx) {
    PACKET;
    if (length < 16 || data + 16 > end)
        return 1;
    u64 a = *(u64 *)data, b = *(u64 *)(data + 8), digest = 0;
    CONVERT(0, u64);
    CONVERT(10, s64);
    CONVERT(20, u32);
    CONVERT(30, s32);
    CONVERT(40, u16);
#ifdef PLANTED_BUG
    CONVERT(50, u16); // zeros instead of the sign
#else
    CONVERT(50, s16);
#endif
    CONVERT(60, u8);
    CONVERT(70, s8);
    u64 less = a < b, below = (s64)a < (s64)b;
    note(80, less + below * 2, &digest);
    note(81, (less != below) + (less && below) * 2, &digest);
    note(82, (less || below) + !less, &digest);
    note(83, (u64)!!a - !!b, &digest);
    return digest ^ digest >> 32;
}
