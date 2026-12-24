// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(tables, ARRAY, 1, u32, struct { u64 cells[64]; });

SEC("xdp")
int checked_in_function(struct xdp_md *ctx) {
    PACKET;
    if (data + 18 > end)
        return 1;
    u32 zero = 0;
    u64 *cells = lookup(&tables, &zero);
#ifdef PLANTED_BUG
    if (!cells || length > 62) // one too low
#else
    if (!cells || length > 63)
#endif
        return 3;
    cells[length]++;
    return 2;
}
