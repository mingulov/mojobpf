// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

struct pair {
    u8 from[4];
    u16 from_port;
    u8 to[4];
    u16 to_port;
};
MAP(open, HASH, 512, struct pair, u32);

SEC("xdp")
int closed_flows(struct xdp_md *ctx) {
    PACKET;
    if (data + 54 > end)
        return 1;
    struct pair key;
    __builtin_memcpy(key.from, data + 26, 4);
    __builtin_memcpy(key.to, data + 30, 4);
    key.from_port = LOAD16(data + 34);
    key.to_port = LOAD16(data + 36);
    u8 flags = data[47];
    u32 one = 1, *count;
    if (flags & 2) {
        update(&open, &key, &one, ANY);
        return 3;
    }
    if (flags & 5) {
#ifdef PLANTED_BUG
        key.to[3] = 0; // deletes another connection
#endif
        return delete(&open, &key) ? 5 : 4;
    }
    count = lookup(&open, &key);
    if (!count)
        return 6;
    *count += 1;
    return 2;
}
