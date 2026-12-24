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

#ifdef PLANTED_BUG
#define REST(a, b) ((b) ? (a) % (b) : (a)) // what BPF does without a test
#else
#define REST(a, b) ((b) ? (a) % (b) : 0)
#endif

#define CALCULATE(first, T)                                                \
    {                                                                      \
        T x = a, y = b;                                                    \
        note(first, (T)(x + y), &digest);                                  \
        note(first + 1, (T)(x - y), &digest);                              \
        note(first + 2, (T)((u64)x * y), &digest);                         \
        note(first + 3, y ? x / y : 0, &digest);                           \
        note(first + 4, REST(x, y), &digest);                              \
        note(first + 5, x & y, &digest);                                   \
        note(first + 6, x | y, &digest);                                   \
        note(first + 7, x ^ y, &digest);                                   \
        note(first + 8, (T)(0 - x), &digest);                              \
        note(first + 9, (T)~x, &digest);                                   \
        note(first + 10, (T)(x * 100 + 77), &digest);                      \
        note(first + 11, (T)(5 - x), &digest);                             \
        note(first + 12, x / 7, &digest);                                  \
        note(first + 13, x % 10, &digest);                                 \
        note(first + 14, y ? 200 / y : 0, &digest);                        \
        note(first + 15, ((x ^ 85) & 60) | 3, &digest);                    \
    }

SEC("xdp")
int unsigned_numbers(struct xdp_md *ctx) {
    PACKET;
    if (length < 16 || data + 16 > end)
        return 1;
    u64 a = *(u64 *)data, b = *(u64 *)(data + 8), digest = 0;
    CALCULATE(0, u64);
    CALCULATE(16, u32);
    CALCULATE(32, u16);
    CALCULATE(48, u8);
    return digest ^ digest >> 32;
}
