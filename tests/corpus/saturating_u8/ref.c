// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(ttls, HASH, 256, u8, u8);

SEC("xdp")
int saturating_u8(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    u8 one = 1, *count = lookup(&ttls, data + 22);
    if (!count) {
        update(&ttls, data + 22, &one, ANY);
        return 2;
    }
#ifdef PLANTED_BUG
    if (*count == 4)
#else
    if (*count == 3)
#endif
        return 3;
    *count += 1;
    return 2;
}
