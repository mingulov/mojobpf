// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(extremes, ARRAY, 2, u32, s32);

SEC("xdp")
int signed_extremes(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
#ifdef PLANTED_BUG
    s32 value = data[0] * 1000; // not sign extended
#else
    s32 value = (s8)data[0] * 1000;
#endif
    u32 low = 0, high = 1;
    s32 *cell = lookup(&extremes, &low);
    if (cell && *cell > value) {
        *cell = value;
        return 3;
    }
    cell = lookup(&extremes, &high);
    if (cell && *cell < value) {
        *cell = value;
        return 4;
    }
    return 2;
}
