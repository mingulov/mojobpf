// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(table, HASH, 32, u16, u64);

SEC("xdp")
int batch_changes(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    int absent = 0;
    for (u32 i = 0; i < 6; i += 2) {
        u16 stored = 500 + data[i] % 16, dropped = 500 + data[i + 1] % 16;
        u64 value = length * i;
        update(&table, &stored, &value, ANY);
        absent += delete(&table, &dropped) != 0;
    }
#ifdef PLANTED_BUG
    return 10 + (absent > 1 ? 1 : absent); // stops counting at one
#else
    return 10 + absent;
#endif
}
