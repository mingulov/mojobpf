// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

struct usage {
    u64 bytes;
    u16 min, max, packets;
    u8 periods;
    s8 balance;
};
MAP(ports, HASH, 64, u16, struct usage);

SEC("xdp")
int port_usage(struct xdp_md *ctx) {
    PACKET;
    if (data + 38 > end)
        return 1;
    u16 port = LOAD16(data + 36);
    s8 change = data[0] % 4 - 2;
    struct usage *seen = lookup(&ports, &port);
    if (!seen) {
        struct usage first = {length, length, length, 1, 0, change};
        update(&ports, &port, &first, ANY);
        return 3;
    }
    seen->bytes += length;
    if (seen->packets >= 20) {
        seen->min = seen->max = length;
        seen->packets = 1;
        seen->periods++;
        return 4;
    }
    seen->packets++;
    seen->balance += change;
#ifdef PLANTED_BUG
    if (seen->max > length) // compares the wrong way round
#else
    if (seen->max < length)
#endif
        seen->max = length;
    if (seen->min > length)
        seen->min = length;
    return 2;
}
