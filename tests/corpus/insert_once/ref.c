// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(first, HASH, 256, u32, u64);
MAP(last_error, ARRAY, 1, u32, s64);

SEC("xdp")
int insert_once(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    u32 source = LOAD32(data + 26), zero = 0;
#ifdef PLANTED_BUG
    s64 status = lookup(&first, &source) ? -17 : 0;
    update(&first, &source, &length, ANY); // replaces the first length
#else
    s64 status = update(&first, &source, &length, NOEXIST);
#endif
    if (!status)
        return 3;
    update(&last_error, &zero, &status, ANY);
    return 2;
}
