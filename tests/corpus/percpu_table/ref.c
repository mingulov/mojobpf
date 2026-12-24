// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(sums, PERCPU_HASH, 64, u16, s32);

SEC("xdp")
int percpu_table(struct xdp_md *ctx) {
    PACKET;
    if (data + 38 > end)
        return 1;
    u16 port = LOAD16(data + 36);
    s32 amount = data[0] - 128, *sum = lookup(&sums, &port);
    if (!sum) {
        update(&sums, &port, &amount, NOEXIST);
        return 3;
    }
    *sum += amount;
#ifdef PLANTED_BUG
    if ((u32)*sum <= 300) // drops every negative sum
#else
    if (*sum >= -300 && *sum <= 300)
#endif
        return 2;
    delete(&sums, &port);
    return 4;
}
