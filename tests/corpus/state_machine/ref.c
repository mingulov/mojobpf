// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(states, ARRAY, 8, u32, u32);

SEC("xdp")
int state_machine(struct xdp_md *ctx) {
    PACKET;
    if (data + 54 > end)
        return 1;
    u32 key = data[5] % 8, *state = lookup(&states, &key);
    u8 flags = data[47];
    if (!state)
        return 0;
    switch (*state) {
    case 0:
        if (!(flags & 2))
            return 4;
        *state = 1;
        return 11;
    case 1:
#ifndef PLANTED_BUG // a half-open connection cannot be closed
        if (flags & 5) {
            *state = 0;
            return 10;
        }
#endif
        if (!(flags & 16))
            return 4;
        *state = 2;
        return 12;
    default:
        if (!(flags & 5))
            return 4;
        *state = 0;
        return 10;
    }
}
