// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(latest, HASH, 128, u16, u32);
MAP(gaps, HASH, 1024, u64, s32);

SEC("xdp")
int sequence_gap(struct xdp_md *ctx) {
    PACKET;
    if (data + 54 > end)
        return 1;
    u16 port = LOAD16(data + 34);
    u32 now = LOAD32(data + 38), *before = lookup(&latest, &port);
    if (!before) {
        update(&latest, &port, &now, ANY);
        return 2;
    }
#ifdef PLANTED_BUG
    u64 key = (u64)now - *before; // the borrow reaches the upper half
#else
    u64 key = (u32)(now - *before);
#endif
    s32 gap = now - *before;
    update(&gaps, &key, &gap, ANY);
    *before = now;
    return gap < 0 ? 4 : 3;
}
