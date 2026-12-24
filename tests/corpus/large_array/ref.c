// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(marks, ARRAY, 70000, u32, u8);

SEC("xdp")
int large_array(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
#ifdef PLANTED_BUG
    u32 key = (u16)((data[0] * 256 + data[1]) * 2);
#else
    u32 key = (data[0] * 256 + data[1]) * 2;
#endif
    u8 *mark = lookup(&marks, &key);
    if (!mark)
        return 4;
    *mark += 1;
    return 3;
}
