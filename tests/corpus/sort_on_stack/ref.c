// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(medians, ARRAY, 256, u32, u32);

SEC("xdp")
int sort_on_stack(struct xdp_md *ctx) {
    PACKET;
    if (data + 20 > end)
        return 1;
    // Put the smallest value first, then the next one, up to the middle.
    u8 cells[7];
    for (int i = 0; i < 7; i++)
        cells[i] = data[i];
#ifdef PLANTED_BUG
    for (int i = 0; i < 3; i++) // leaves the middle unsorted
#else
    for (int i = 0; i < 4; i++)
#endif
        for (int j = i + 1; j < 7; j++)
            if (cells[j] < cells[i]) {
                u8 smaller = cells[j];
                cells[j] = cells[i];
                cells[i] = smaller;
            }
    u32 median = cells[3];
    u32 *count = lookup(&medians, &median);
    if (count)
        *count += 1;
    return median;
}
