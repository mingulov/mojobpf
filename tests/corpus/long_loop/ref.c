// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(digest, ARRAY, 1, u32, u64);

SEC("xdp")
int long_loop(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u32 zero = 0;
    u64 *saved = lookup(&digest, &zero);
    if (!saved)
        return 0;
    u64 state = *saved ^ data[0];
    u32 rounds = length % 1024;
#ifdef PLANTED_BUG
    for (u32 i = 1; i < rounds; i++) { // leaves out the first round
#else
    for (u32 i = 0; i < rounds; i++) {
#endif
        state ^= state >> 29;
        state = state * 0x9E3779B1ULL + i;
    }
    *saved = state;
    return (u16)state;
}
