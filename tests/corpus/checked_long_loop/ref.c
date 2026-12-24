// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(digits, ARRAY, 16, u32, u64);
MAP(sums, ARRAY, 4, u32, u64);

#ifdef PLANTED_BUG
#define ROUNDS 199 // leaves out the last round
#else
#define ROUNDS 200
#endif

SEC("xdp")
int checked_long_loop(struct xdp_md *ctx) {
    PACKET;
    u64 total = 0;
    u32 result = 3;
    for (u32 i = 0; i < ROUNDS; i++) {
        u8 *byte = data + i;
        if (byte + 1 > end) {
            result = 2;
            break;
        }
        total += *byte;
        u32 digit = *byte % 16;
        u64 *count = lookup(&digits, &digit);
        if (count)
            *count += 1;
    }
    u64 *sum = lookup(&sums, &result);
    if (sum)
        *sum += total;
    return result;
}
