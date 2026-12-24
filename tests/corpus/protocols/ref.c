// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(proto_packets, ARRAY, 256, u32, u64);
MAP(proto_bytes, ARRAY, 256, u32, u64);

SEC("xdp")
int protocols(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    if (LOAD16(data + 12) != 0x0008)
        return 2;
    u32 key = data[23];
    u64 *count = lookup(&proto_packets, &key);
    if (count)
        ++*count;
    u64 *bytes = lookup(&proto_bytes, &key);
    if (bytes)
#ifdef PLANTED_BUG
        *bytes += length - 14; // leaves out the Ethernet header
#else
        *bytes += length;
#endif
    return 3;
}
