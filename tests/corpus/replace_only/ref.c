// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(ports, HASH, 128, u16, u32);

SEC("xdp")
int replace_only(struct xdp_md *ctx) {
    PACKET;
    if (data + 54 > end)
        return 1;
    u16 port = LOAD16(data + 34);
    u32 sequence = LOAD32(data + 38);
    int syn = data[47] & 2;
#ifdef PLANTED_BUG
    long status = update(&ports, &port, &sequence, ANY);
#else
    long status = update(&ports, &port, &sequence, syn ? ANY : EXIST);
#endif
    if (syn)
        return 3;
    return status ? status : 2;
}
