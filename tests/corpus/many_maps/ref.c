// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(m_u8, ARRAY, 3, u32, u8);
MAP(m_i16, ARRAY, 5, u32, s16);
MAP(m_u32, ARRAY, 7, u32, u32);
MAP(m_i64, ARRAY, 9, u32, s64);
MAP(h_u8, HASH, 8, u8, u64);
MAP(h_i32, HASH, 300, s32, u16);
MAP(h_i64, HASH, 300, s64, s8);
MAP(l_u16, LRU_HASH, 2000, u16, u32);
MAP(p_u16, PERCPU_ARRAY, 2, u32, u16);

// Store one value and count a refusal.
#define PUT(map, K, key, V, value)                                         \
    do {                                                                   \
        K k = key;                                                         \
        V v = value;                                                       \
        refused += update(&map, &k, &v, ANY) != 0;                         \
    } while (0)

SEC("xdp")
int many_maps(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u8 a = data[0], b = data[5];
    int refused = 0;
    PUT(m_u8, u32, b % 4, u8, a);
    PUT(m_i16, u32, b % 8, s16, a - 200);
    PUT(m_u32, u32, b % 8, u32, length << 20);
    PUT(m_i64, u32, b, s64, -(s64)length);
    PUT(h_u8, u8, a % 16, u64, length << 40);
    PUT(h_i32, s32, -(s32)a, u16, length);
#ifdef PLANTED_BUG
    PUT(h_i64, s64, (u32)(b - 3), s8, a); // not sign extended
#else
    PUT(h_i64, s64, b - 3, s8, a);
#endif
    PUT(l_u16, u16, a * 256 + b, u32, length);
    PUT(p_u16, u32, b % 2, u16, a * 257);
    return refused;
}
