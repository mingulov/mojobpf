// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "../bpf.h"

MAP(watched, ARRAY, 1, u32, u32);
MAP(calls, HASH, 16, u32, u64);
MAP(halves, ARRAY, 2, u32, u32);

static u64 (*const current_pid_tgid)(void) = (void *)14;

SEC("tracepoint/syscalls/sys_enter_getpid")
int tracepoint_calls(void *ctx) {
    u32 zero = 0, process = current_pid_tgid() >> 32;
    u32 *target = lookup(&watched, &zero);
#ifdef PLANTED_BUG
    if (!target)
#else
    if (!target || *target != process)
#endif
        return 0;
    u64 one = 1, *count = lookup(&calls, &process);
    u32 key = 1;
    if (!count) {
        update(&calls, &process, &one, ANY);
    } else {
        *count += 1;
        key = *count % 2;
    }
    u32 *half = lookup(&halves, &key);
    if (half)
        *half += 1;
    return 0;
}
