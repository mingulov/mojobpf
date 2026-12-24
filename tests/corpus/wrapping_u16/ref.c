// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(volume, HASH, 64, u16, u16);

SEC("xdp")
int wrapping_u16(struct xdp_md *ctx) {
    PACKET;
    if (data + 38 > end)
        return 1;
    u16 key = data[36] * 256 + data[37], add = length * 37;
    u16 *sum = lookup(&volume, &key);
    if (!sum) {
        update(&volume, &key, &add, ANY);
        return 2;
    }
    u32 wide = (u32)*sum + add;
    *sum = wide;
#ifdef PLANTED_BUG
    return wide > 0x10000 + 0x7fff ? 3 : 2; // misses small overflows
#else
    return wide > 0xffff ? 3 : 2;
#endif
}
