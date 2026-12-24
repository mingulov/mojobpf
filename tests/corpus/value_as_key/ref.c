// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(class_of, ARRAY, 256, u32, u32);
MAP(classes, ARRAY, 8, u32, u64);

SEC("xdp")
int value_as_key(struct xdp_md *ctx) {
    PACKET;
    if (data + 34 > end)
        return 1;
    u32 host = data[29], class = data[1] % 16;
    u32 *known = lookup(&class_of, &host);
    if (!known)
        return 4;
#ifdef PLANTED_BUG
    *known = class; // too early: the new class is counted
    u64 *count = lookup(&classes, known);
#else
    u64 *count = lookup(&classes, known);
    *known = class;
#endif
    if (!count)
        return 4;
    *count += 1;
    return 3;
}
