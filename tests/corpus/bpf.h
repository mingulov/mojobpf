// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The few kernel definitions that the C references need.
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed char s8;
typedef short s16;
typedef int s32;
typedef long long s64;

#define SEC(name) __attribute__((section(name), used))
#define MAP(name, kind, entries, K, V)                                     \
    struct {                                                               \
        int (*type)[kind];                                                 \
        int (*max_entries)[entries];                                       \
        K *key;                                                            \
        V *value;                                                          \
    } name SEC(".maps")

enum { HASH = 1, ARRAY = 2, PERCPU_HASH = 5, PERCPU_ARRAY = 6, LRU_HASH = 9 };
enum { ANY = 0, NOEXIST = 1, EXIST = 2 };

struct xdp_md {
    u32 data, data_end, data_meta;
};

static void *(*const lookup)(void *map, const void *key) = (void *)1;
static long (*const update)(void *map, const void *key, const void *value,
                            u64 flags) = (void *)2;
static long (*const delete)(void *map, const void *key) = (void *)3;

// The packet as bytes, and its length. Packet data is not aligned.
#define PACKET                                                             \
    u8 *data = (u8 *)(long)ctx->data, *end = (u8 *)(long)ctx->data_end;    \
    __attribute__((unused)) u64 length = end - data
#define LOAD16(at) (*(u16 *)(at))
#define LOAD32(at) (*(u32 *)(at))

char _license[] SEC("license") = "Apache-2.0 WITH LLVM-exception";
