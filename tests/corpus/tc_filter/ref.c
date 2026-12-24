// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(decisions, ARRAY, 3, u32, u64);

struct __sk_buff {
    u32 other_fields[19];
    u32 data, data_end;
};

SEC("classifier")
int tc_filter(struct __sk_buff *ctx) {
    PACKET;
    u32 key = 0;
    if (data + 54 <= end) {
        u32 port = data[36] * 256 + data[37];
        key = 1;
        if (data[23] == 6 && (port == 23 || port == 2323))
            key = 2;
#ifdef PLANTED_BUG
        if (data[23] == 1 && length >= 200)
#else
        if (data[23] == 1 && length > 200)
#endif
            key = 2;
    }
    u64 *count = lookup(&decisions, &key);
    if (count)
        *count += 1;
    return key == 2 ? 2 : 0;
}
