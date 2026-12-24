// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(octets, PERCPU_ARRAY, 4, u32, u64);
MAP(packets, PERCPU_ARRAY, 4, u32, u32);

SEC("xdp")
int percpu_counters(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u32 key = data[5] % 4;
    u64 *bytes = lookup(&octets, &key);
    if (bytes)
        *bytes += length;
    u32 *count = lookup(&packets, &key);
    if (!count)
        return 0;
    *count += 1;
#ifdef PLANTED_BUG
    return *count % 4 == 1 ? 3 : 2;
#else
    return *count % 4 ? 2 : 3;
#endif
}
