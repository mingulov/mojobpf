// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(slots, ARRAY, 16, u32, u64);

static __attribute__((noinline)) u64 scatter(u64 value, u64 salt) {
#ifdef PLANTED_BUG
    return ((value ^ salt << 7) * 0x9E3779B97F4A7C15ULL >> 59) % 16;
#else
    return (value ^ salt << 7) * 0x9E3779B97F4A7C15ULL >> 60;
#endif
}

SEC("xdp")
int called_function(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    u8 salt = data[0];
    u32 key = scatter(LOAD32(data + 26), salt);
    u64 *sum = lookup(&slots, &key);
    if (sum)
        *sum += length;
    return key * 256 + salt;
}
