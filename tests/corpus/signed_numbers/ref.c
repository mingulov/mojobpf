// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(results, ARRAY, 64, u32, u64);

static __attribute__((always_inline)) void note(u32 at, u64 result,
                                                u64 *digest) {
    u64 *cell = lookup(&results, &at);
    if (cell)
        *cell = *cell * 31 + result;
    *digest = *digest * 31 + result;
}

// a / b rounded towards minus infinity; / of C rounds towards zero.
static __attribute__((always_inline)) s64 quotient(s64 a, s64 b) {
    u64 x = a < 0 ? 0 - (u64)a : a, y = b < 0 ? 0 - (u64)b : b;
    if (!y)
        return 0;
#ifdef PLANTED_BUG
    if ((a ^ b) < 0)
        return 0 - x / y; // like C
#else
    if ((a ^ b) < 0)
        return 0 - (x + y - 1) / y;
#endif
    return x / y;
}

#define CALCULATE(first, T)                                                \
    {                                                                      \
        T x = a, y = b, low = x < -100 ? -100 : x;                         \
        note(first, (T)((u64)x + y), &digest);                             \
        note(first + 1, (T)((u64)x - y), &digest);                         \
        note(first + 2, (T)((u64)x * y), &digest);                         \
        note(first + 3, (T)(0 - (u64)x), &digest);                         \
        note(first + 4, ~x, &digest);                                      \
        note(first + 5, (T)(x < 0 ? 0 - (u64)x : x), &digest);             \
        note(first + 6, x < y ? x : y, &digest);                           \
        note(first + 7, x < y ? y : x, &digest);                           \
        note(first + 8, low > 100 ? 100 : low, &digest);                   \
        note(first + 9, (T)(3 - (u64)x * 7), &digest);                     \
        note(first + 10, (T)((u64)x - 100), &digest);                      \
        note(first + 11, x >> 3, &digest);                                 \
        note(first + 12, x & 7, &digest);                                  \
        note(first + 13, quotient(x, y), &digest);                         \
        note(first + 14, x > y ? x : (T)(0 - (u64)y), &digest);            \
        note(first + 15, (x ^ y) & ~3, &digest);                           \
    }

SEC("xdp")
int signed_numbers(struct xdp_md *ctx) {
    PACKET;
    if (length < 16 || data + 16 > end)
        return 1;
    u64 a = *(u64 *)data, b = *(u64 *)(data + 8), digest = 0;
    CALCULATE(0, s64);
    CALCULATE(16, s32);
    CALCULATE(32, s16);
    CALCULATE(48, s8);
    return digest ^ digest >> 32;
}
