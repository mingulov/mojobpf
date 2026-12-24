// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(results, ARRAY, 56, u32, u64);

static __attribute__((always_inline)) void note(u32 at, u64 result,
                                                u64 *digest) {
    u64 *cell = lookup(&results, &at);
    if (cell)
        *cell = *cell * 31 + result;
    *digest = *digest * 31 + result;
}

#ifdef PLANTED_BUG
#define SHIFT_RIGHT(S, x, n) ((x) >> (n)) // the sign is lost
#else
#define SHIFT_RIGHT(S, x, n) ((S)(x) >> (n))
#endif

#define SHIFT(first, T, S)                                                 \
    {                                                                      \
        T x = a;                                                           \
        u32 last = sizeof(T) * 8 - 1, n = b & last;                        \
        note(first, (T)(x << n), &digest);                                 \
        note(first + 1, x >> n, &digest);                                  \
        note(first + 2, SHIFT_RIGHT(S, x, n), &digest);                    \
        note(first + 3, (T)(x << n), &digest);                             \
        note(first + 4, x >> n, &digest);                                  \
        note(first + 5, SHIFT_RIGHT(S, x, n), &digest);                    \
        note(first + 6, (T)(x << 3), &digest);                             \
        note(first + 7, x >> 5, &digest);                                  \
        note(first + 8, SHIFT_RIGHT(S, x, 5), &digest);                    \
        note(first + 9, x >> last, &digest);                               \
        note(first + 10, SHIFT_RIGHT(S, x, last), &digest);                \
        note(first + 11, 1ull << n, &digest);                              \
        note(first + 12, (S)(T)(x << n), &digest);                         \
        note(first + 13, (S)(T)(x << 3), &digest);                         \
    }

SEC("xdp")
int shift_counts(struct xdp_md *ctx) {
    PACKET;
    if (length < 16 || data + 16 > end)
        return 1;
    u64 a = *(u64 *)data, b = *(u64 *)(data + 8), digest = 0;
    SHIFT(0, u64, s64);
    SHIFT(14, u32, s32);
    SHIFT(28, u16, s16);
    SHIFT(42, u8, s8);
    return digest ^ digest >> 32;
}
