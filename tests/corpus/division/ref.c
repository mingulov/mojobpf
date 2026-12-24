// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(sizes, HASH, 1024, u64, u64);
MAP(rests, ARRAY, 7, u32, u64);

SEC("xdp")
int division(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u64 parts = data[5] % 8;
    if (!parts)
        return 4;
#ifdef PLANTED_BUG
    u64 size = (length + parts - 1) / parts; // rounds up
#else
    u64 size = length / parts;
#endif
    u32 rest = length % parts;
    update(&sizes, &size, &parts, ANY);
    u64 *count = lookup(&rests, &rest);
    if (count)
        *count += 1;
    return rest ? 3 : 2;
}
