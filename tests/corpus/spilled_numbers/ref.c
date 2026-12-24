// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(results, ARRAY, 4, u32, u64);

static __attribute__((always_inline)) void note(u32 at, u64 result,
                                                u64 *digest) {
    u64 *cell = lookup(&results, &at);
    if (cell)
        *cell = *cell * 31 + result;
    *digest = *digest * 31 + result;
}

#define LOAD(T, offset) (*(T *)(data + (offset)))

SEC("xdp")
int spilled_numbers(struct xdp_md *ctx) {
    PACKET;
    if (length < 48 || data + 48 > end)
        return 1;
    u64 a = *(u64 *)data, b = *(u64 *)(data + 8), digest = 0;
    u8 u8a = data[16], u8b = data[30] * 3, k = a ^ u8a;
    s8 s8a = data[17], s8b = data[31] - 100;
    u16 u16a = LOAD(u16, 18), u16b = LOAD(u16, 32) * 5, i = a + u16a;
    s16 s16a = LOAD(s16, 20), s16b = LOAD(s16, 34) - 30000;
    u32 u32a = LOAD(u32, 22), u32b = LOAD(u32, 36) * 7;
    s32 s32a = LOAD(s32, 26), s32b = LOAD(s32, 40) ^ s16a;
    s32 j = (u32)b - (u32)s32a;
    u64 c = a * 3 + b, d = a ^ b * 5, f = (u64)LOAD(u32, 44) * u32a;
    u64 g = f ^ c;
    s64 e = (s64)(a - b) >> 9, h = (s64)s8a * s16b;

    note(0, c ^ u8a, &digest);
    note(1, (u64)s8a + u16a + s16a + u32a, &digest);
    note(2, (u64)s32a ^ u8b ^ s8b ^ d, &digest);
    u64 sum = (u64)u8a + (u64)s8a * 3 + (u64)u16a * 5 + (u64)s16a * 7;
    sum += (u64)u32a * 11 + (u64)s32a * 13 + (u64)u8b * 17 + (u64)s8b * 19;
    sum += (u64)u16b * 23 + (u64)s16b * 29 + (u64)u32b * 31;
#ifdef PLANTED_BUG
    sum += (u64)(u32)s32b * 37; // comes back without its sign
#else
    sum += (u64)s32b * 37;
#endif
    sum += c * 41 + d * 43 + (u64)e * 47 + f * 53 + g * 59 + (u64)h * 61;
    sum += (u64)i * 67 + (u64)j * 71 + (u64)k * 73 + (a < b) * 79ull;
    sum += a * 83 + b * 89;
    note(3, sum, &digest);
    return digest ^ digest >> 32;
}
