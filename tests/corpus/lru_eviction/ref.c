// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(recent, LRU_HASH, 32, u32, u64);
MAP(all_keys, HASH, 1024, u32, u64);

SEC("xdp")
int lru_eviction(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u32 key = LOAD32(data);
    u64 value = (length << 32) + key;
    update(&all_keys, &key, &value, ANY);
#ifdef PLANTED_BUG
    value = length << 32;
#endif
    if (update(&recent, &key, &value, ANY))
        return 4;
    u64 *stored = lookup(&recent, &key);
    return stored && *stored == value ? 2 : 4;
}
