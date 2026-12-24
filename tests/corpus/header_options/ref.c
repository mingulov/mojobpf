// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(ports, HASH, 128, u16, u64);

SEC("xdp")
int header_options(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    if (LOAD16(data + 12) != 0x0008 || data[23] != 17)
        return 2;
#ifdef PLANTED_BUG
    u8 *udp = data + 34; // ignores header options
#else
    u8 *udp = data + 14 + (data[14] & 15) * 4;
#endif
    if (udp + 8 > end)
        return 4;
    u16 port = LOAD16(udp + 2);
    u64 one = 1, *count = lookup(&ports, &port);
    if (count)
        *count += 1;
    else
        update(&ports, &port, &one, ANY);
    return 3;
}
