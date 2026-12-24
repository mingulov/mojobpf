// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(seen, HASH, 5, u32, u64);

SEC("xdp")
int many_live_values(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    u32 key = data[5], mix;
    u64 one = 1, *count = lookup(&seen, &key);
    long status = 0;
    if (!count)
        status = update(&seen, &key, &one, ANY);
    else if (*count < 3)
        *count += 1;
    else
        status = delete(&seen, &key);
    mix = data[0] * 3 + data[1];
    mix ^= data[2] * 5 + data[3];
    mix ^= data[4] * 7 + data[6];
#ifdef PLANTED_BUG
    mix ^= data[7] * 11 + data[7]; // the wrong value survived
#else
    mix ^= data[7] * 11 + data[8];
#endif
    mix = (mix ^ data[9]) * 13 + (u32)length + key;
    return mix + (status ? 1000000 : 0);
}
