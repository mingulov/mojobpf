// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(types, HASH, 512, u16, u32);
MAP(tags, HASH, 512, u16, u32);

SEC("xdp")
int vlan_offset(struct xdp_md *ctx) {
    PACKET;
    if (data + 18 > end)
        return 1;
    int tagged = data[12] == 0x81 && data[13] == 0;
    u16 type = LOAD16(data + 12), tag = LOAD16(data + 14);
    u32 bytes = length, one = 1;
    if (tagged) {
        update(&tags, &tag, &bytes, ANY);
#ifndef PLANTED_BUG // counts the tag as the type
        type = LOAD16(data + 16);
#endif
    }
    u32 *count = lookup(&types, &type);
    if (count)
        *count += 1;
    else
        update(&types, &type, &one, ANY);
    return tagged ? 3 : 2;
}
