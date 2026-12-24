// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(cells, ARRAY, 4, u32, u64);

SEC("xdp")
int array_errors(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    u32 key;
    switch (data[1] % 5) {
    case 0:
        key = data[2] + 4;
        return update(&cells, &key, &length, ANY);
    case 1:
        key = 1;
#ifdef PLANTED_BUG
        return update(&cells, &key, &length, ANY);
#else
        return update(&cells, &key, &length, NOEXIST);
#endif
    case 2:
        key = 2;
        return delete(&cells, &key);
    case 3:
        key = 3;
        return update(&cells, &key, &length, NOEXIST | EXIST);
    }
    key = 0;
    return update(&cells, &key, &length, ANY);
}
