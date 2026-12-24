// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(flows, HASH, 64, u64, u32);

SEC("xdp")
int flow_bytes(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
#ifdef PLANTED_BUG
    u64 key = ((u64)LOAD32(data + 26) << 32) + (s32)LOAD32(data + 30);
#else
    u64 key = ((u64)LOAD32(data + 26) << 32) + LOAD32(data + 30);
#endif
    u32 bytes = length, *sum = lookup(&flows, &key);
    if (!sum) {
        update(&flows, &key, &bytes, ANY);
        return 3;
    }
    *sum += bytes;
    return 2;
}
