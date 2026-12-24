// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(digits, ARRAY, 16, u32, u64);
MAP(lengths, ARRAY, 1, u32, u64);

SEC("xdp")
int counted_long_loop(struct xdp_md *ctx) {
    PACKET;
    u64 rounds = 0;
    while (rounds < 200 && data + rounds + 1 <= end) {
        u32 digit = data[rounds] & 15;
        u64 *count = lookup(&digits, &digit);
        if (count)
            *count += 1;
        rounds++;
    }
    u32 zero = 0;
    update(&lengths, &zero, &rounds, ANY);
#ifdef PLANTED_BUG
    return rounds <= 200 ? 2 : 3; // takes a full count for a short packet
#else
    return rounds < 200 ? 2 : 3;
#endif
}
