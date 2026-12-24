// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(history, ARRAY, 8, u32, u64);

SEC("xdp")
int shift_history(struct xdp_md *ctx) {
    PACKET;
    u32 key = 7;
    u64 *cell = lookup(&history, &key);
    int action = cell && length > *cell ? 3 : 2;
    // Carry each old value into the next cell, from the bottom up.
    u64 carried = length;
#ifdef PLANTED_BUG
    for (u32 i = 0; i < 7; i++) {
#else
    for (u32 i = 0; i < 8; i++) {
#endif
        u32 at = i;
        cell = lookup(&history, &at);
        if (cell) {
            u64 old = *cell;
            *cell = carried;
            carried = old;
        }
    }
    return action;
}
