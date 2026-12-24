// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(entries, HASH, 16, u32, u32);

SEC("xdp")
int renew(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u32 key = (u32)data[5] << 24, one = 1, fresh = length - length % 4;
    u32 *entry = lookup(&entries, &key);
    if (!entry)
        return update(&entries, &key, &one, NOEXIST) ? 104 : 4;
    if (*entry % 4 != 3) {
        *entry += 1;
        return 2;
    }
#ifdef PLANTED_BUG
    *entry = one;
    return 3;
#endif
    if (delete(&entries, &key))
        return 103;
    return update(&entries, &key, &fresh, NOEXIST) ? 103 : 3;
}
