<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF SDK reference (surface 1.10)

The `mojobpf` package is the only library a kernel program can use. It comes
with the installed tool, so you import it and add no path.

| Module | Contents |
|---|---|
| `mojobpf.maps` | Maps declared in the source, `atomic_add`, `FixedArray`, update flags; the older map handles |
| `mojobpf.packet` | XDP packet bounds, length checks, byte, half and word loads |
| `mojobpf.parse` | Ethernet header fields, one optional VLAN tag |
| `mojobpf.checksum` | Ones-complement checksum arithmetic |
| `mojobpf.events` | Ring buffer records, PID, clock and CPU number |
| `mojobpf.helpers` | Map and socket buffer helpers as plain calls |
| `mojobpf.core` | One CO-RE field read and one existence check |
| `mojobpf.uprobe` | The first argument of a probed function |

```mojo
from mojobpf.packet import XDP_PASS, load_u8
from mojobpf import packet
import mojobpf.packet as pkt
```

A name or module that the SDK does not have is a compile error
(`tests/packaging/test_sdk_compat.py::test_frontend_import_negatives`). Names
with a leading underscore are internal.

What a program may contain is in the [supported subset](supported-subset.md).

## Maps

Declare a map once, with `comptime`, and use it by that name. The manifest
needs no map table.

```mojo
from mojobpf.maps import ArrayMap
from mojobpf.packet import XdpCtx, load_u8, packet_addr, packet_base, packet_short

comptime packets = ArrayMap["proto_packets", UInt64, 256]


@export
def count_protocols(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 34):
        return 2
    var data = packet_base(packet_addr(frame, 0))
    var seen = packets.lookup(UInt32(load_u8(data, 23)))
    if seen:
        seen[] += 1
    return 2
```

| Declaration | Kernel map type | Key |
|---|---|---|
| `ArrayMap[name, V, max_entries]` | array | `UInt32` |
| `PercpuArrayMap[name, V, max_entries]` | per-CPU array | `UInt32` |
| `HashMap[name, K, V, max_entries]` | hash | `K` |
| `LruHashMap[name, K, V, max_entries]` | LRU hash | `K` |
| `PercpuHashMap[name, K, V, max_entries]` | per-CPU hash | `K` |

All are short forms of `Map[name, kind, K, V, max_entries]`.

* The name is a C identifier of at most 15 characters. It is the name that
  `bpftool` shows. A program may use up to 64 maps.
* Keys and values are integers of 8 to 64 bits, or structs of them (below).
  `max_entries` is at least 1.
* `lookup(key)` returns a `MapValue`. Test it with `if value:`, then read or
  change the stored value with `value[]`. A program without the test builds
  with a warning (`MBPF340`), and the kernel usually refuses it.
* `update(key, value, flags=0)` and `delete(key)` return 0 or a negative
  kernel error code. The flags are `BPF_ANY` (0, create or replace),
  `BPF_NOEXIST` (only create) and `BPF_EXIST` (only replace).
* An array with 4 entries has the keys 0 to 3, and every entry exists from
  the start. `delete` always fails on an array. The build refuses a constant
  key past the end with `MBPF307`.
* A per-CPU map keeps one value for each CPU. `value[]` is the one of the CPU
  that runs the program; user space reads them all.

`value[] += 1` is not atomic: when several CPUs change one entry at the same
time, counts get lost. `value.add(n)` adds in one step
(`tests/compile/test_struct_maps.py::test_no_count_is_lost_when_cpus_hit_the_same_entry`).
It takes integers of 32 and 64 bits, also negative amounts for signed ones.
The kernel has no atomic add for 8 and 16 bits. For those, and for other
calculations, use a per-CPU map.

If you list a map with integer keys and values in the manifest too, its facts
must match the source
(`tests/compile/test_general_programs.py::test_map_table_must_match_the_source`).

### Struct keys and values

This program counts the packets and bytes of every flow. Several CPUs may
run it at once without losing a count.

```mojo
from mojobpf.maps import BPF_NOEXIST, HashMap, atomic_add
from mojobpf.packet import (
    XdpCtx, load_u16_le, load_u32_le, load_u8, packet_addr, packet_base,
    packet_len, packet_short,
)


@fieldwise_init
struct Flow(TrivialRegisterPassable):
    var source: UInt32
    var destination: UInt32
    var source_port: UInt16
    var destination_port: UInt16
    var protocol: UInt32


@fieldwise_init
struct Stats(TrivialRegisterPassable):
    var packets: UInt64
    var bytes: UInt64


comptime flows = HashMap["flows", Flow, Stats, 4096]


@export
def count_flows(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var frame = XdpCtx.from_ctx(ctx)
    if packet_short(frame, 38):
        return 2
    var data = packet_base(packet_addr(frame, 0))
    var flow = Flow(
        load_u32_le(data, 26), load_u32_le(data, 30),
        load_u16_le(data, 34), load_u16_le(data, 36),
        UInt32(load_u8(data, 23)),
    )
    var stats = flows.lookup(flow)
    if not stats:
        _ = flows.update(flow, Stats(0, 0), BPF_NOEXIST)
        stats = flows.lookup(flow)
    if stats:
        atomic_add(stats[].packets, 1)
        atomic_add(stats[].bytes, packet_len(frame))
    return 2
```

(`tests/compile/test_struct_maps.py::test_documented_flow_counter`)

* A struct is passed like an integer: `lookup(flow)`, `update(flow,
  stats)`, `delete(flow)`. It must be `TrivialRegisterPassable`. Its
  fields are integers, further structs and arrays of both, for example
  `FixedArray[UInt8, 16]` for an IPv6 address
  (`tests/compile/test_struct_maps.py::test_nested_structs_and_address_arrays`).
  `Bool`, floating point, pointers and other library types are refused.
* `value[].field += 1` changes one field in the map, and `value[] =
  Stats(1, 2)` all of them
  (`tests/compile/test_struct_maps.py::test_struct_value_changed_in_place_and_by_update`).
  Neither is atomic.
* `atomic_add(value[].field, n)` adds to one field in one step.
  `value.add(n)` is the same for a value that is itself an integer. Adding
  to a local copy of the struct is refused, because it would not change
  the map.
* A struct may not have padding: unused bytes that align a wide field
  after a narrow one, or that fill up the end. The kernel compares keys
  byte by byte, and would copy such bytes to userspace. The message names
  the struct and the place. Order the fields from wide to narrow, and
  add an explicit field for what is left at the end, such as
  `var reserved: UInt16`
  (`tests/compile/test_struct_maps.py::test_refused_program_names_code_line_and_remedy`).
* An operation needs its key and value on the 512-byte stack only while it
  runs, so many operations on a large key take no more than one
  (`tests/compile/test_struct_maps.py::test_many_operations_on_a_large_key`).
  Variables of your own that stay in use between operations need stack
  too. A key takes at most 512 bytes. A value that is only changed through
  `lookup` takes no stack and may be larger
  (`tests/compile/test_struct_maps.py::test_large_struct_value_stays_in_the_map`).
* The object describes struct keys and values by size only. Their names
  and fields are not in the map's BTF, so `bpftool map dump` prints raw
  bytes, or one number if both the key and the value have 1, 2, 4 or 8
  bytes.

### Arrays in keys and values

`FixedArray[T, count]` holds `count` integers or structs. This program
keeps a histogram of the packet sizes in one map value.

```mojo
from mojobpf.maps import ArrayMap, FixedArray, atomic_add
from mojobpf.packet import XdpCtx, packet_len


@fieldwise_init
struct Sizes(TrivialRegisterPassable):
    var packets: UInt64
    var cells: FixedArray[UInt64, 16]


comptime sizes = ArrayMap["sizes", Sizes, 1]


@export
def count_sizes(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var value = sizes.lookup(0)
    if not value:
        return 2
    var hundreds = packet_len(XdpCtx.from_ctx(ctx)) // 100
    atomic_add(value[].packets, 1)
    if hundreds < 16:
        atomic_add(value[].cells[hundreds], 1)
    return 2
```

(`tests/compile/test_struct_maps.py::test_documented_histogram`)

* `value[].cells[i]` is the element in the map, not a copy. Read it,
  change it with `value[].cells[i] += 1`, or add to it with `atomic_add`.
  The array may be larger than the stack
  (`tests/compile/test_struct_maps.py::test_histogram_in_a_struct_value`).
* The kernel wants to see both limits of a variable index, or it refuses to
  load the program. Keep the index an unsigned number and use it as it is:
  `if n < 16: value[].cells[n] += 1`. Every integer type can be an index
  (`tests/compile/test_struct_maps.py::test_index_of_any_integer_type`). If
  the count is a power of two, `cells[n & 15]` needs no `if`. Do not write
  `var i = Int(n)` before the check: `Int` can be negative, `if i < 16` says
  nothing about that, and the kernel may answer "unbounded min value". Do
  not cut the number to `UInt8` or `UInt16` either: the kernel does not see
  that the check of the cut number holds for the index.
  A remainder needs a check or a mask as well: Linux up to 6.18 does not
  know that `n % 10` is less than 10. For `cells[n - 1]` write
  `if n - 1 < 16`, because Linux 6.6 learns nothing from `n >= 1`.
* The compiler does not check the index, and the kernel only checks that
  the access stays inside the whole map value, or inside the stack for a
  local variable. With a limit that is too high, a program can load and read or
  change the fields or variables next to the array, or old stack contents.
* A `FixedArray` can also be the key or value type of a map, a local
  variable, or the element type of another one. Its argument `fill` sets
  all elements, and `len(array)` is the count. There is no list of values
  and no `for x in array`: set and read different elements in a loop over
  the index
  (`tests/compile/test_struct_maps.py::test_array_as_value_key_and_local_variable`,
  `tests/compile/test_struct_maps.py::test_array_of_structs_and_of_arrays`).
  A local variable takes its whole size on the 512-byte stack, and so does
  its copy for `update`
  (`tests/compile/test_struct_maps.py::test_copies_of_arrays_take_no_stack_for_their_elements`).
* Copy or clear an array of more than 64 elements in a loop, and also copy
  between two map values that way. A function that is not inlined cannot
  take an array as such: give it a pointer to the array, or the elements
  that it needs.

## Arithmetic

Integers of 8 to 64 bits wrap around when a result does not fit, signed ones
too. The results are compared with C on real kernels
(`tests/kernel/test_corpus.py::test_programs_match_c`).

* Check the divisor before you use `/`, `//` or `%`, and keep shift counts
  below the width. Mojo does not say what `/` by zero gives; for two
  constants the program does not compile. A division by zero that is still
  there when the program runs gives 0, as BPF defines it
  (`tests/compile/test_general_programs.py::test_division_by_zero_is_defined`),
  but do not rely on it.
* Signed numbers divide as in all of Mojo: `//` rounds down, `%` has the sign
  of the divisor, and `/` rounds toward zero
  (`tests/compile/test_general_programs.py::test_signed_division`). BPF
  divides only unsigned numbers. Where the build cannot see that a number is
  not negative, it adds a few instructions, so use `UInt64` for lengths and
  times.
* The functions of `std.bit` work, such as `byte_swap`,
  `count_trailing_zeros`, `pop_count` and `rotate_bits_left`. `min` and `max`
  take two numbers here; write `max(max(a, b), c)` for three.

## Loops

A loop with a constant number of rounds is often unrolled into straight code.
LLVM decides by the size of the body, and a range with a step, such as
`range(0, 12, 3)`, stays a loop; write `range(4)` and multiply by 3 instead
(`tests/compile/test_general_programs.py::test_loop_with_steps`).

A loop over packet bytes that stays a loop needs a length check in every
round. Linux 7.4 can refuse one that relies on a check in front of the loop.
Compute the address once and use it for the check and for the read:

```mojo
for i in range(200):
    var byte = packet_addr(frame, UInt64(i))
    if addr_short(byte, frame, 1):
        break
    total += UInt64(load_u8(packet_base(byte), 0))
```

(`tests/compile/test_general_programs.py::test_long_loop_with_a_check_in_every_round`)

## `mojobpf.packet`

For XDP programs. The kernel refuses a program that reads packet bytes
without a length check in front.

* `XDP_DROP` (1), `XDP_PASS` (2).
* `XdpCtx.from_ctx(ctx)`: the start and end of the packet.
* `packet_len(frame)`: the number of bytes.
* `packet_short(frame, need)`: true if the packet has fewer than `need` bytes.
* `packet_addr(frame, off)`: the address of byte `off`, as a number.
* `addr_short(addr, frame, size)`: true if `size` bytes at `addr` do not fit.
* `packet_base(addr)`: a checked address as a byte pointer. Call it on the
  very address that you checked: the kernel remembers the check for that
  computation only.
* `load_u8(base, off)`, `load_u16_le(base, off)`, `load_u32_le(base, off)`:
  little-endian loads at any alignment
  (`tests/differential/test_scalars.py::test_byte_load_identity`).
* `Cursor(base, off)` with `advance(step)`, `u8()` and `u8_at(k)`: a position
  in the packet.

## `mojobpf.parse`

Ethernet fields in network byte order. Check 14 bytes first, or 18 for a
frame with a VLAN tag.

* `load_u16_be(base, off)`: a 16-bit field.
* `outer_ethertype(base)`: bytes 12 and 13. `is_vlan_tag(field)` says whether
  it is `0x8100`.
* `vlan_tci(base)`, `vlan_id(tci)`, `inner_ethertype(base)`: for a tagged
  frame (`tests/kernel/test_parse_checksum_sdk.py::test_vlan_actions`).

## `mojobpf.checksum`

* `cksum_add(sum, word)`: add one 16-bit word in network order to a 32-bit sum.
* `cksum_fold(sum)`: fold the carries into 16 bits.
* `cksum_finalize(sum)`: fold and complement, the value to send
  (`tests/differential/test_scalars.py::test_checksum_fold_and_finalize`).

## `mojobpf.events`

`bpf_get_current_pid_tgid()`, `bpf_ktime_get_ns()` and
`bpf_get_smp_processor_id()` work with every kind of map:

```mojo
var process = UInt32(bpf_get_current_pid_tgid() >> 32)
_ = last_seen.update(process, UInt64(bpf_ktime_get_ns()))
```

(`tests/compile/test_general_programs.py::test_tracepoint_program_with_helpers`)

Ring buffers cannot be declared in the source yet. A program that uses one
declares all its maps in the manifest and uses the [handles](#the-10-interface-still-supported).

* The record has 32 bytes. `event_slot()` points to it, and
  `event_version_slot()`, `event_size_slot()`, `event_tgid_slot()`,
  `event_tid_slot()`, `event_cpu_slot()`, `event_seq_slot()` and
  `event_time_slot()` point to its fields.
* `RingbufHandle.load(size)` with the size in bytes, the same as in the manifest.
* `bpf_ringbuf_output(map, record, 32, 0)` copies the record into the ring.
  It returns 0 or an error code.
* `bpf_ringbuf_reserve(map, 32, 0)` returns a record inside the ring. Test
  `is_null()`, write through `unsafe_reserve_ptr()`, then call
  `bpf_ringbuf_submit` or `bpf_ringbuf_discard` once on every path. This
  needs the profile `linux-bpfel-v3-reserve`.
* `EventRecord` and the `EVENT_*` constants describe the layout. The Python
  function `mojobpf.events.decode_event_record` reads the record in user
  space (`tests/unit/test_event_decoder.py::test_fuzz_never_crashes_and_classifies`).

Examples: [copy](../examples/tracepoint_events/README.md) and
[reserve](../examples/ringbuf_reserve/README.md).

## `mojobpf.helpers`

`bpf_skb_load_bytes(ctx, offset, to, length)` and
`bpf_skb_store_bytes(ctx, offset, from, length, flags)` copy bytes between a
socket buffer and a local variable, for socket filter and TC programs
(profile `linux-bpfel-v3-net`). `flags` must be 0. Test the result.
The variable is an array of `UInt32`, passed like this:

```mojo
var words = Array[UInt32, 2](fill=0)
var to = words.unsafe_ptr().unsafe_origin_cast[MutAnyOrigin]()
if bpf_skb_load_bytes(ctx, 12, to, 8) != 0:
    return 0
```

`Array` comes from `std.collections`.

The position and the length must stay inside the variable for sure, and the
length must not be 0. For 64 bytes write `max(min(length, 64), 1)` or
`(length & 63) + 1`
(`tests/compile/test_general_programs.py::test_part_of_a_local_array_as_helper_memory`,
`tests/compile/test_general_programs.py::test_helper_memory_past_a_local_array`).

## `mojobpf.uprobe` and `mojobpf.core`

* `uprobe_first_arg(ctx)`: the first argument of the probed function, x86-64
  only (profile `linux-bpfel-v3-uprobe`,
  [example](../examples/uprobe_counter/README.md)).
* `core_read_task_pid(value)` and `core_exists_task_scx()`: one CO-RE field
  of `task_struct` and one test whether a field exists. They need
  `core = true` and the profile `linux-bpfel-v3-core`. The field is read from
  a copy of a `task_struct` that the program finds in a map, so pass the
  result of a lookup. The value has to be as large as the structure up to that
  field on every kernel you use; here it has 8 KiB
  (`tests/compile/test_general_programs.py::test_relocated_field_of_a_map_declared_in_the_source`):

  ```mojo
  comptime tasks = ArrayMap["tasks", FixedArray[UInt64, 1024], 1]
  ```

  ```mojo
  var task = tasks.lookup(0)
  if task:
      return Int32(core_read_task_pid(task) & 1)
  ```

## The 1.0 interface, still supported

Programs written for 1.0 keep building. New programs do not need it, except
for ring buffers. A program uses either these handles or maps declared in the
source, not both (`MBPF337`).

The maps are in the manifest's `[[maps]]` table, with `UInt32` keys,
`UInt64` values and at most one map of each kind for a program:

```mojo
var found = bpf_map_lookup(MapHandle.load().addr, key_slot())
if found.is_null():
    return 2
var slot = value_slot()
slot[unsafe_offset=0] = found.unsafe_value_ptr()[unsafe_offset=0] + 1
_ = bpf_map_update(MapHandle.load().addr, key_slot(), slot, Int64(BPF_ANY))
```

* `MapHandle`, `PercpuHandle`, `HashHandle`, `LruHandle` and
  `PercpuHashHandle`, each with `.load().addr`: the map of the manifest. The
  handle must fit the map type there.
* `key_slot()`, `key_slot1()`, `key_slot2()`, `key_slot3()`: a new key that
  holds 0, 1, 2 or 3. `value_slot()`: a new value that holds 0.
* `bpf_map_lookup`, `bpf_map_update`, `bpf_map_delete` in `mojobpf.helpers`.
  A lookup returns a `LookupResult` with `is_null()` and `unsafe_value_ptr()`.

Each slot call makes a slot of its own
(`compiler/tests/test_manifest_maps.py::test_each_slot_keeps_its_own_content`).
A complete program is the [XDP counter](../examples/xdp_counter/README.md).

## Versions

The SDK surface version is `1.10`
(`tests/unit/test_sdk_surface.py::test_sdk_version_pinned`). Within one major
version names are only added
(`tests/packaging/test_sdk_compat.py::test_additive_only_within_major`); the
list of names and signatures is checked against the sources
(`tests/unit/test_sdk_surface.py::test_export_list_matches_tree`). Every build
records the tool and SDK versions.
