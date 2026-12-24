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

#define EACH_BIT for (u32 i = 0; i < bits; i++)

// The bits, or bytes, of a number in reverse order.
static __attribute__((always_inline)) u64 reverse(u64 x, u32 bits, u32 step) {
    u64 result = 0;
    for (u32 i = 0; i < bits; i += step)
        result = result << step | (x >> i & ((1u << step) - 1));
    return result;
}

static __attribute__((always_inline)) u64 zeros_below(u64 x, u32 bits) {
    u64 all = 1, count = 0;
    EACH_BIT {
        all &= ~(x >> i);
        count += all;
    }
    return count;
}

static __attribute__((always_inline)) u64 ones(u64 x, u32 bits) {
    u64 count = 0;
    EACH_BIT count += x >> i & 1;
    return count;
}

#define BITS(T) (sizeof(T) * 8)
#define ROTATE(T, x, n) ((T)((T)(x) << (n) | (T)(x) >> (BITS(T) - (n)) % BITS(T)))

#define COUNT(first, T)                                                    \
    {                                                                      \
        T x = a;                                                           \
        u32 bits = BITS(T), turn = b % bits;                               \
        u64 above = zeros_below(reverse(x, bits, 1), bits);                \
        note(first, above, &digest);                                       \
        note(first + 1, zeros_below(x, bits), &digest);                    \
        note(first + 2, ones(x, bits), &digest);                           \
        note(first + 3, reverse(x, bits, 1), &digest);                     \
        note(first + 4, ROTATE(T, x, turn), &digest);                      \
        note(first + 5, bits - above, &digest);                            \
    }

SEC("xdp")
int bit_operations(struct xdp_md *ctx) {
    PACKET;
    if (length < 16 || data + 16 > end)
        return 1;
    u64 a = *(u64 *)data, b = *(u64 *)(data + 8), digest = 0;
    COUNT(0, u64);
    COUNT(6, u32);
    COUNT(12, u16);
    COUNT(18, u8);
    note(24, ROTATE(u64, a, 5), &digest);
    note(25, ROTATE(u32, a, 5), &digest);
    note(26, ROTATE(u16, a, 5), &digest);
    note(27, ROTATE(u8, a, 5), &digest);
    note(28, ROTATE(u64, a, 61), &digest);
    note(29, ROTATE(u32, a, 29), &digest);
    note(30, ROTATE(u16, a, 13), &digest);
    note(31, ROTATE(u8, a, 5), &digest);
    note(32, reverse(a, 64, 8), &digest);
#ifdef PLANTED_BUG
    note(33, reverse(a, 32, 16), &digest); // swaps halves, not bytes
#else
    note(33, reverse(a, 32, 8), &digest);
#endif
    note(34, reverse(a, 16, 8), &digest);
    note(35, (s32)reverse(a, 32, 8), &digest);
    note(36, (s16)reverse(a, 16, 8), &digest);
    note(37, data[1] << 8 | data[2], &digest);
    note(38, (u32)(reverse(LOAD32(data + 3), 32, 8) + 1), &digest);
    note(39, reverse(b, 32, 8) < reverse(a, 32, 8), &digest);
    return digest ^ digest >> 32;
}
