// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(results, ARRAY, 2, u32, u64);

SEC("xdp")
int ip_checksum(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    if (data[12] != 8 || data[13] != 0 || data[14] != 0x45)
        return 2;
    u64 sum = 0;
#ifdef PLANTED_BUG
    for (int i = 0; i < 18; i += 2) // leaves out the last word
#else
    for (int i = 0; i < 20; i += 2)
#endif
        sum += LOAD16(data + 14 + i);
    sum = (sum & 0xffff) + (sum >> 16);
    sum += sum >> 16;
    sum &= 0xffff;
    u32 key = sum != 0xffff;
    u64 *count = lookup(&results, &key);
    if (count)
        *count += 1;
    return key ? 4 : 3;
}
