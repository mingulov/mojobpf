// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(results, ARRAY, 26, u32, u64);

struct fields {
    u64 l;
    s64 sl;
    u32 w;
    s32 sw;
    u16 h;
    s16 sh;
    u8 b;
    s8 sb;
    u8 bytes[10];
};
MAP(fields, ARRAY, 2, u32, struct fields);

static __attribute__((always_inline)) void note(u32 at, u64 result,
                                                u64 *digest) {
    u64 *cell = lookup(&results, &at);
    if (cell)
        *cell = *cell * 31 + result;
    *digest = *digest * 31 + result;
}

#define LOAD(T, offset) (*(T *)(data + (offset)))

// Four numbers of 16 bits in one word. For an array, clang would compute the
// address of an element with "|", which the kernel refuses.
#define HALF(at) ((u16)(halves >> (at) * 16))
#define SET_HALF(at, value)                                                \
    halves = (halves & ~(0xffffull << (at) * 16)) |                        \
             (u64)(u16)(value) << (at) * 16

SEC("xdp")
int odd_offsets(struct xdp_md *ctx) {
    PACKET;
    if (length < 64 || data + 64 > end)
        return 1;
    u64 a = *(u64 *)data, b = *(u64 *)(data + 8), digest = 0;
    note(0, LOAD(u64, 23), &digest);
    note(1, LOAD(s64, 37), &digest);
    note(2, LOAD(u32, 19), &digest);
    note(3, LOAD(s32, 33), &digest);
    note(4, LOAD(u16, 17), &digest);
#ifdef PLANTED_BUG
    note(5, LOAD(s16, 32), &digest); // rounds the offset up
#else
    note(5, LOAD(s16, 31), &digest);
#endif
    note(6, LOAD(u8, 45), &digest);
    note(7, LOAD(s8, 47), &digest);
    note(8, LOAD(u16, 49), &digest);
    note(9, LOAD(u32, 51), &digest);

    LOAD(u16, 17) = a;
    LOAD(u32, 21) = b;
    LOAD(u64, 27) = a ^ b;
    LOAD(s8, 25) = b;
    note(10, LOAD(u64, 16), &digest);
    note(11, LOAD(u64, 24), &digest);
    note(12, LOAD(u64, 32), &digest);

    u64 halves = 0x0007000700070007;
    // One at a time: clang would copy a whole initializer from a
    // constant section, which bpftool loads as one more map.
    s32 words[4];
    for (int i = 0; i < 4; i++) {
        words[i] = -7;
        asm volatile("" ::: "memory");
    }
    SET_HALF(a & 3, b);
    words[b & 3] = a;
    SET_HALF(b & 3, HALF(b & 3) + 1);
    note(13, (u32)HALF(0) << 16 | HALF(1), &digest);
    note(14, (u32)HALF(2) << 16 | HALF(3), &digest);
    note(15, words[a & 3], &digest);
    note(16, words[3] ^ words[1], &digest);

    u32 half = a & 1;
    struct fields *stored = lookup(&fields, &half);
    if (!stored)
        return 1;
    note(17, stored->l, &digest);
    note(18, stored->sl >> 1, &digest);
    note(19, stored->w, &digest);
    note(20, stored->sw, &digest);
    note(21, stored->h, &digest);
    note(22, stored->sh, &digest);
    note(23, stored->b, &digest);
    note(24, stored->sb, &digest);
    note(25, stored->bytes[b & 7], &digest);
    stored->l = a;
    stored->sl = b;
    stored->w = b >> 7;
    stored->sw = b;
    stored->h += a;
    stored->sh = a;
    stored->b = b;
    stored->sb -= a;
    stored->bytes[a & 7] = b >> 3;
    stored->bytes[9] ^= a;
    return digest ^ digest >> 32;
}
