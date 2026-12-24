<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF SDK reference (surface 1.10)

The `mojobpf` Mojo package is the only importable surface a kernel
program may use. It ships eight modules under the packaged SDK
directory (resolved through the installed tool, never the caller's
working directory):

| Module | Contents |
|---|---|
| `mojobpf.packet` | XDP context handle, length guards, byte/half/word loads, cursor |
| `mojobpf.parse` | Ethernet field accessors with one optional VLAN tag |
| `mojobpf.checksum` | Incremental ones-complement checksum arithmetic |
| `mojobpf.helpers` | Map lookup/update/delete wrappers plus the nullable result type |
| `mojobpf.maps` | Maps declared in the source; array, per-CPU array, hash, LRU hash, and per-CPU hash map handles, key/value slots, constants |
| `mojobpf.events` | Fixed-record ring-buffer output: record layout, field views, PID/clock/CPU/output wrappers, ring handle, explicit reserve/submit/discard vocabulary |
| `mojobpf.core` | CO-RE field vocabulary: relocated `task_struct.pid` read plus `task_struct.scx` existence check |
| `mojobpf.uprobe` | Controlled-uprobe register vocabulary: pinned x86-64 first-argument read |

Every name below is pinned: the export list, the signatures, and
this document's test citations are checked mechanically
(`tests/unit/test_sdk_surface.py::test_export_list_matches_tree`,
`tests/unit/test_sdk_surface.py::test_sdk_doc_citations_resolve`).
A claim without a citation is not a claim.

## Version and compatibility

The SDK surface version is `1.10`
(`tests/unit/test_sdk_surface.py::test_sdk_version_pinned`).
Within one major version only additive changes are allowed: new
modules or new names may appear, but removing or renaming a module
or name, or changing a pinned signature, requires a major-version
bump. Version 1.1 adds exactly the `mojobpf.events` module,
version 1.2 adds exactly the `mojobpf.core` module, version 1.3
adds exactly `HashHandle` and `MAP_TYPE_HASH` to the
`mojobpf.maps` module, version 1.4 adds exactly
`ReserveResult`, `bpf_ringbuf_reserve`, `bpf_ringbuf_submit`,
`bpf_ringbuf_discard`, and the three reservation helper-ID
constants to the `mojobpf.events` module, version 1.5 adds
exactly the `mojobpf.uprobe` module
(`uprobe_first_arg` plus the word and byte constants), and
version 1.6 adds exactly `LruHandle` and `MAP_TYPE_LRU_HASH`
to the `mojobpf.maps` module, version 1.7 adds exactly
`bpf_skb_load_bytes`, `bpf_skb_store_bytes`, and the two skb
helper-ID constants to the `mojobpf.helpers` module, and
version 1.8 adds exactly `PercpuHashHandle` and
`MAP_TYPE_PERCPU_HASH` to the `mojobpf.maps` module, and
version 1.9 adds exactly `Map`, `MapValue`, `ArrayMap`,
`PercpuArrayMap`, `HashMap`, `LruHashMap`, and `PercpuHashMap`
to the `mojobpf.maps` module, and version 1.10 adds exactly
`atomic_add`, `FixedArray` and `MapValue.add` to it; the 1.0
surface is frozen and enforced as an unchanged subset of the
current one
(`tests/packaging/test_sdk_compat.py::test_additive_only_within_major`).

Every build stamps the tool and SDK versions into its provenance
and evidence sidecar, and both versions join the cache key, so
objects built under different versions never share a cache entry
(`tests/unit/test_build_commands.py::test_build_stamps_tool_and_sdk_versions`,
`tests/unit/test_artifact_publication.py::test_schemas_valid_and_conform`).

## Import rules

These are the only accepted import shapes (verified against the
Mojo 1.2.0 frontend; `as` aliases are transparent):

```mojo
from mojobpf.packet import XDP_PASS, load_u8
from mojobpf import packet
import mojobpf.packet
import mojobpf.packet as pkt
```

The frontend rejects anything else at the source layer: an unknown
module (`unable to locate module`), an unknown name (`module
... does not contain ...`, including any leading-underscore name,
which is reserved for internals and never exported), a name from
the wrong module, and paths deeper than `mojobpf.<module>`
(`... is a module, not a package`)
(`tests/packaging/test_sdk_compat.py::test_frontend_import_negatives`).

## `mojobpf.packet`

Bounds-checked packet access. Guard discipline: every packet load
is dominated by a length guard, and a tripped guard returns
`GUARD_ACTION`, which is `XDP_DROP` (fail closed). The guard
values and the fail-closed rule are pinned against the ABI record
(`tests/elf/test_layouts.py::test_sdk_constants_match_record`).

* `XDP_DROP` (`1`), `XDP_PASS` (`2`): the two return actions.
  Both are observed in the kernel on crafted frames
  (`tests/kernel/test_packet_sdk.py::test_fixed_byte_actions`).
* `XdpCtx` / `XdpCtx.from_ctx(ctx)`: the three context words
  (`data`, `data_end`, `data_meta`) loaded from the kernel
  context. The loader is checked against an independent model
  (`tests/differential/test_scalars.py::test_context_loader`).
* `packet_short(ctx, need)`: true when fewer than `need` packet
  bytes are available. Guard arithmetic matches the oracle
  (`tests/differential/test_scalars.py::test_length_guard_arithmetic`,
  `tests/differential/test_scalars.py::test_length_and_address_values`),
  and short frames take the guard path in the kernel
  (`tests/kernel/test_packet_sdk.py::test_short_guard_actions`,
  `tests/kernel/test_packet_sdk.py::test_guard_paths`).
* `packet_len(ctx)`: `data_end` minus `data`, in bytes. A
  length-derived offset (`length mod 64`) classifies in the kernel
  (`tests/kernel/test_packet_sdk.py::test_var_offset_actions`).
* `packet_addr(ctx, off)` / `addr_short(addr, ctx, size)`: byte
  address of offset `off`, and the check that `size` bytes there
  stay in the packet. The address form matches the oracle
  (`tests/differential/test_scalars.py::test_address_guard_arithmetic`)
  and guards a variable offset in the kernel
  (`tests/kernel/test_packet_sdk.py::test_var_offset_actions`).
* `packet_base(addr)`: reinterprets a guarded address as a byte
  pointer. Call exactly once per program, on the guarded address:
  the verifier ties the checked range to one address computation,
  so the guarded and loaded values must be the same computation.
  The tied empty template emits no instructions of its own
  (packet objects carry no call instructions:
  `tests/elf/test_packet_struct.py::test_no_runtime_calls`).
  Content-derived addressing (a second packet pre-load feeding
  the address computation) is outside the supported subset and
  unproven: no refusal proof is claimed here. See the
  architecture document's [explicit
  non-claims](architecture.md#explicit-non-claims) for the
  documented boundary.
* `load_u8(base, off)`, `load_u16_le(base, off)`,
  `load_u32_le(base, off)`: alignment-safe little-endian loads;
  the caller must have guarded. Byte identity, exhaustive endian
  pairs, and boundary words match the oracle
  (`tests/differential/test_scalars.py::test_byte_load_identity`,
  `tests/differential/test_scalars.py::test_exhaustive_endian_pairs`,
  `tests/differential/test_scalars.py::test_boundary_words`),
  and each width classifies in the kernel
  (`tests/kernel/test_packet_sdk.py::test_fixed_byte_actions`,
  `tests/kernel/test_packet_sdk.py::test_half_actions`,
  `tests/kernel/test_packet_sdk.py::test_word_actions`).
* `Cursor(base, off)` / `advance(step)` / `u8()` / `u8_at(k)`:
  packet base plus a guarded offset; constant steps fold away.
  The cursor shape classifies in the kernel
  (`tests/kernel/test_packet_sdk.py::test_cursor_actions`).

Verifier notes: no packet dereference in any fixture is
unguarded (`tests/elf/test_packet_struct.py::test_guarded_loads`,
`tests/elf/test_packet_struct.py::test_variable_offset_guard`),
boundary frames take specified paths
(`tests/kernel/test_packet_sdk.py::test_boundary_frames`), and the
deliberately unguarded fixture keeps its loads visible so the
verifier (not the compiler) is what rejects it
(`tests/elf/test_packet_struct.py::test_unguarded_has_loads_but_no_guard`,
`tests/kernel/test_packet_sdk.py::test_negatives_rejected_by_verifier`).

## `mojobpf.parse`

Ethernet header fields in network (big-endian) order over a
guarded base. Untagged callers guard 14 bytes, tagged callers 18;
offsets stay constant so the single-reinterpretation shape holds.

* `load_u16_be(base, off)`: one 16-bit network-order field
  (little-endian load plus a swap). Endian pairs match the oracle
  (`tests/differential/test_scalars.py::test_exhaustive_endian_pairs`)
  and the accessor reads IPv4 EtherTypes in the kernel
  (`tests/kernel/test_parse_checksum_sdk.py::test_eth_actions`).
* `outer_ethertype(base)`: the bytes-12-13 field (EtherType, or
  the tag protocol on a tagged frame; caller guards 14)
  (`tests/kernel/test_parse_checksum_sdk.py::test_eth_actions`,
  `tests/kernel/test_parse_checksum_sdk.py::test_trunc_actions`).
* `vlan_tci(base)`: the tag-control field at bytes 14-15 (caller
  guards 16). `vlan_id(tci)`: its low 12 bits. A tagged frame
  with VLAN identifier 7 classifies in the kernel
  (`tests/kernel/test_parse_checksum_sdk.py::test_vlan_actions`),
  and VLAN fields match the oracle
  (`tests/differential/test_scalars.py::test_vlan_fields`).
* `inner_ethertype(base)`: the inner EtherType at bytes 16-17
  (caller guards 18)
  (`tests/kernel/test_parse_checksum_sdk.py::test_vlan_actions`).
* `is_vlan_tag(field12)`: true when the bytes-12-13 field is
  `0x8100`. Tag dispatch by value (never content-derived
  addressing) is proven on untagged, tagged, and truncated frames
  (`tests/kernel/test_parse_checksum_sdk.py::test_trunc_actions`).

Verifier notes: parse objects reuse the single-reinterpretation
shape with no call instructions
(`tests/elf/test_parse_struct.py::test_no_runtime_calls`), every
dereference is guarded
(`tests/elf/test_parse_struct.py::test_guarded_loads`), and the
two-tier (14/18-byte) guard is structural
(`tests/elf/test_parse_struct.py::test_two_tier_guard`).
Truncated frames prove the guard paths by taking them
(`tests/kernel/test_parse_checksum_sdk.py::test_guard_paths`).

## `mojobpf.checksum`

Incremental 16-bit ones-complement arithmetic over network-order
words. The module touches no packet bytes itself: callers load
each word big-endian and accumulate with explicit unrolled calls
over a bounded window. There are no loops, so after inlining the
verifier sees straight-line arithmetic on values the caller's
length guard already covered. Callers must not mix byte orders
within one digest.

* `cksum_add(sum, word)`: adds one network-order word to a
  32-bit running sum. Accumulation matches the oracle
  (`tests/differential/test_scalars.py::test_checksum_accumulate`).
* `cksum_fold(sum)`: folds every carry bit into 16 bits in two
  stages. The fold matches the oracle's carry loop
  (`tests/differential/test_scalars.py::test_checksum_fold_and_finalize`).
* `cksum_finalize(sum)`: fold plus complement, the transmitted
  checksum
  (`tests/differential/test_scalars.py::test_checksum_fold_and_finalize`).

Checksum windows classify in the kernel with exact digests
(`tests/kernel/test_parse_checksum_sdk.py::test_checksum_actions`,
`tests/kernel/test_parse_checksum_sdk.py::test_checksum_exactness`),
and the arithmetic is present in the object as plain integer
operations (`tests/elf/test_parse_struct.py::test_checksum_arithmetic_present`).

## `mojobpf.helpers`

One wrapper per supported kernel helper, issued as an ordinary
typed call to a reserved compiler-recognized declaration. The
adapter replaces only the callee operand with the standard helper
encoding, so argument registers, the result register, and the
caller-saved clobbers come from ordinary backend call lowering
(`tests/ir/test_helper_lowering.py::test_mir_call_model`,
`tests/ir/test_helper_lowering.py::test_backend_conformance_bytes`).
Every wrapper is force-inlined: kernel programs contain only the
intended helper invocations.

* `bpf_map_lookup(map_addr, key) -> LookupResult` (helper 1) and
  `bpf_map_update(map_addr, key, value, flags) -> Int64`
  (helper 2). The lowered callees and the final `call 1` / `call 2`
  bytes are exact
  (`tests/ir/test_helper_lowering.py::test_lowered_callee_lines`,
  `tests/elf/test_map_btf.py::test_helper_calls_present`), and the
  round trip computes 41 to 42 in the kernel
  (`tests/kernel/test_map_roundtrip.py::test_map_roundtrip_42`).
* `bpf_map_delete(map_addr, key) -> Int64` (helper 3). Deletion
  lowers to helper 3
  (`tests/ir/test_helper_lowering.py::test_delete_lowers_to_helper_3`);
  on arrays and per-CPU arrays (preallocated entries) it always
  fails with `-EINVAL` in the kernel while entries survive
  (`tests/kernel/test_array_maps.py::test_delete_refused_and_entry_survives`,
  `tests/kernel/test_generalized_arrays.py::test_delete_refused_four_entries`,
  `tests/kernel/test_mojo_percpu.py::test_delete_refused_four_entries`),
  while on hash maps (entries created on update) it reports `0`
  and the entry is gone
  (`tests/kernel/test_hash_maps.py::test_kernel_delete_removes_entries`,
  `tests/kernel/test_hash_maps.py::test_userspace_delete_lifecycle`).
* `LookupResult` / `is_null()` / `unsafe_value_ptr()`: the lookup
  result is a nullable address as a plain integer (`0` is null).
  Callers must branch on `is_null` before converting. The 6.x
  kernel verifier rejects any use that skips the check; the 7.x
  verifier additionally refines single-entry-array key-0 lookups
  as never-null and accepts that shape (the suites pin both
  behaviors per lane)
  (`tests/kernel/test_map_roundtrip.py::test_unchecked_verifier_outcome`,
  `tests/kernel/test_array_maps.py::test_unchecked_verifier_outcome`,
  `tests/kernel/test_hash_maps.py::test_unchecked_rejected_by_verifier`).
* `BPF_FUNC_map_lookup_elem` (`1`), `BPF_FUNC_map_update_elem`
  (`2`), `BPF_FUNC_map_delete_elem` (`3`): the helper IDs the
  wrappers lower to. They are pinned conveniences; the emitted
  IDs are what the lowering proofs check.
* `bpf_skb_load_bytes(ctx, offset, to, length) -> Int64`
  (helper 26) and `bpf_skb_store_bytes(ctx, offset, src,
  length, flags) -> Int64` (helper 9). The packet buffer is a
  key slot or, in a program that declares its maps in the
  source, any local variable. `flags` must be 0, and callers
  must branch on the status. The socket classifier reads its
  byte through the load wrapper and the TC store fixture
  writes through the store wrapper
  (`tests/ir/test_audit.py::test_skb_socket_load_validates`,
  `tests/ir/test_audit.py::test_skb_tc_store_validates`,
  `tests/elf/test_net_struct.py::test_net_program_layout`).
  Position and length must surely stay inside the variable, and
  the length must not be 0, which the kernel refuses. For 64
  bytes write `max(min(length, 64), 1)` or `(length & 63) + 1`.
  To go through
  the parts of a variable, count them and multiply: `i * 16` for
  `i in range(4)`
  (`tests/compile/test_general_programs.py::test_part_of_a_local_array_as_helper_memory`,
  `tests/compile/test_general_programs.py::test_helper_memory_past_a_local_array`,
  `tests/compile/test_general_programs.py::test_the_parts_of_a_local_array`).
* `BPF_FUNC_skb_load_bytes` (`26`),
  `BPF_FUNC_skb_store_bytes` (`9`): the helper IDs the skb
  wrappers lower to, pinned like the map helper IDs.

Map programs must keep nothing live across a helper call: a value
defined before a call and used after it is rejected
(`tests/compile/test_subset_rejection.py::test_genuine_liveness_violation_rejected`).
Only three shapes are exempt, each structurally (values that must
meet after their producing calls): the combined workload's action
selector and frame length, the tracepoint counter's filter and
PID/TID values, and the event emitter's filter, helper results,
and sequence
(`tests/ir/test_audit.py::test_combined_count_vector_exact`,
`tests/ir/test_audit.py::test_tracepoint_family_validates`,
`tests/ir/test_audit.py::test_event_module_passes_audit_and_validate`).

## `mojobpf.maps`

### Maps declared in the source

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

* `ArrayMap[name, V, max_entries]` and `PercpuArrayMap[...]` have
  `UInt32` keys. `HashMap[name, K, V, max_entries]`,
  `LruHashMap[...]` and `PercpuHashMap[...]` name the key type too.
  All are spellings of `Map[name, kind, K, V, max_entries]`.
* The name is a C identifier of at most 15 characters. Keys and
  values are integers of 8 to 64 bits, or [structs of
  them](#struct-keys-and-values).
* `lookup(key)` returns a `MapValue`. Test it (`if value:`), then
  read or change the stored value with `value[]`. The build accepts a
  program without the test; the kernel does not.
* `update(key, value, flags=0)` and `delete(key)` return 0 or a
  negative kernel error code. All three update flags work. `delete`
  always fails on arrays. An array with 4 entries has the keys 0 to 3;
  the build refuses a larger constant key with `MBPF307`.
* `value[] += 1` is not atomic: when several CPUs change one entry at
  the same time, counts get lost. `value.add(n)` adds in one step and
  loses nothing
  (`tests/compile/test_struct_maps.py::test_no_count_is_lost_when_cpus_hit_the_same_entry`).
  It takes integers of 32 and 64 bits, also negative amounts for signed
  ones. The kernel has no atomic add for 8 and 16 bits; there, and for
  other calculations, use a per-CPU map.
* Many short loops with a constant number of rounds are unrolled, but not
  all: LLVM decides by the size of the body, and a range with a step, such
  as `range(0, 12, 3)`, stays a loop. Write `range(4)` and multiply by 3
  instead (`tests/compile/test_general_programs.py::test_loop_with_steps`).
  A loop over packet bytes that stays a loop needs a length check in every
  round: Linux 7.4 can refuse one that relies on a check
  in front of it. A check in every round is always safe. Compute the
  address once and use it for the check and for the read:

  ```mojo
  for i in range(200):
      var byte = packet_addr(frame, UInt64(i))
      if addr_short(byte, frame, 1):
          break
      total += UInt64(load_u8(packet_base(byte), 0))
  ```

  (`tests/compile/test_general_programs.py::test_long_loop_with_a_check_in_every_round`)
* A program may use up to 64 maps, any entry name, and any program
  type and section of its profile. The manifest needs no `[[maps]]`
  table. If it lists one, its facts must match the source
  (`tests/compile/test_general_programs.py::test_map_table_must_match_the_source`).
* These maps and the handles below cannot be mixed in one program
  (`tests/compile/test_general_programs.py::test_refused_program_names_code_line_and_remedy`).

[Diagnostics](diagnostics.md#all-programs-without-co-re-relocations) lists
what is refused.

### Arithmetic

Integers of 8 to 64 bits wrap around when a result does not fit, signed
ones too. The results are compared with C on real kernels
(`tests/kernel/test_corpus.py::test_programs_match_c`, programs such as
`unsigned_numbers` and `signed_numbers` in `tests/corpus/`).

* Check the divisor before you use `/`, and keep shift counts below the
  width. Mojo does not say what `/` by zero gives; for two constants the
  program does not compile. `//` and `%` give 0. A division by zero that
  is still there when the program runs gives 0, as BPF defines it
  (`tests/compile/test_general_programs.py::test_division_by_zero_is_defined`),
  but do not rely on it.
* BPF cannot divide signed numbers, so `/`, `//` and `%` do not build for
  them, and neither do `Int(n) // 10` and `i % 4` in a loop over `range`
  (`tests/compile/test_general_programs.py::test_refused_program_names_code_line_and_remedy`).
  Divide unsigned numbers: `UInt64(i) % 4`. For a power of two there is a
  form that rounds down like Mojo, also for negative numbers: `x >> 3` for
  `x // 8` and `x & 7` for `x % 8`. For any other divisor, divide the
  absolute values; `tests/corpus/signed_numbers/prog.mojo` has a function
  for it.
* The functions of `std.bit` work, such as `byte_swap`,
  `count_trailing_zeros`, `pop_count` and `rotate_bits_left`. `min` and
  `max` take two numbers here; write `max(max(a, b), c)` for three.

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
  local variable. With a limit that is too high, a program can load and
  change the fields or variables next to the array.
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

The rest of this section describes the handles.

### Map handles

Array, per-CPU array, hash, LRU hash, and per-CPU hash maps
with `u32` keys and `u64` values in 1-4 entries, declared in
loader-compatible form with
map BTF (the single-entry core map below is the one wider
value). The key/value widths and counts are pinned against the
ABI record
(`tests/elf/test_layouts.py::test_sdk_constants_match_record`),
and the emitted map type, dimensions, and relocations are exact
per shape (`tests/elf/test_generalized_maps.py::test_btf_dims_per_shape`,
`tests/elf/test_generalized_maps.py::test_map_section_and_relocations_per_shape`,
`tests/elf/test_generalized_maps.py::test_bpftool_accepts_btf_per_shape`).
Per-CPU-hash maps are implemented in-tree but unclaimed: no
admitted profile accepts the kind (builds using it are refused
with `MBPF101`/`MBPF205`), so the per-CPU-hash handle and
semantics in this section document the frozen SDK surface, not
a support claim (see [compatibility](compatibility.md)).

* `MapHandle.load()` / `PercpuHandle.load()` /
  `HashHandle.load()` / `LruHandle.load()` /
  `PercpuHashHandle.load()`: the map address from its metadata
  section. The per-CPU, hash, LRU, and per-CPU-hash loads add a
  kind tag that emits no code; the array load is untagged.
  Same-shape read-modify-write objects share code exactly, and
  kinds differ in exactly one BTF word; delete twins
  additionally differ exactly in the per-deletion
  status-comparison immediates (array expects `-EINVAL`, hash,
  LRU, and per-CPU hash expect success)
  (`tests/elf/test_generalized_maps.py::test_kind_is_one_btf_word`).
  Exactly one map symbol is declared
  (`tests/elf/test_map_contract.py::test_single_map_symbol_and_shared_declaration`),
  and mixing tagged with untagged loads, or per-CPU, hash, LRU,
  and per-CPU-hash tags with each other, in one program is
  refused
  (`tests/elf/test_generalized_maps.py::test_mixed_kind_refused`,
  `tests/elf/test_generalized_maps.py::test_mixed_hash_kind_refused`,
  `tests/elf/test_generalized_maps.py::test_mixed_hash_percpu_refused`,
  `tests/elf/test_generalized_maps.py::test_mixed_lru_kind_refused`,
  `tests/elf/test_generalized_maps.py::test_mixed_lru_percpu_refused`,
  `tests/elf/test_generalized_maps.py::test_mixed_percpuhash_kind_refused`,
  `tests/elf/test_generalized_maps.py::test_mixed_percpuhash_percpu_refused`).
* `key_slot()` / `key_slot1()` / `key_slot2()` / `key_slot3()`:
  a new key that holds 0, 1, 2 or 3. Every call gives a key of its
  own, which a later call does not change
  (`compiler/tests/test_manifest_maps.py::test_each_slot_keeps_its_own_content`).
  On an array, a key past the last entry finds nothing. If the key is a
  constant, the build refuses it with `MBPF307`
  (`compiler/tests/test_manifest_maps.py::test_a_constant_key_past_the_last_entry`).
* `value_slot()`: a new value to store through, one for each call.
  A slot is used in the round of a loop that makes it; keeping it
  after that round is refused with `MBPF318`
  (`compiler/tests/test_manifest_maps.py::test_a_slot_from_the_round_before`).
  A new value slot holds 0, also in each round of a loop
  (`compiler/tests/test_manifest_maps.py::test_a_slot_that_only_some_rounds_write`).
  One that is used but never written is refused with `MBPF307`
  (`compiler/tests/test_manifest_maps.py::test_a_value_slot_that_was_never_written`),
  and a slot passed to a `@no_inline` function with `MBPF302`
  (`compiler/tests/test_manifest_maps.py::test_a_slot_stays_in_the_entry`).
* `BPF_ANY` (`0`): create the entry or replace its value. On
  arrays and per-CPU arrays every entry exists already.
  `BPF_NOEXIST` and `BPF_EXIST` do only one of the two. The flags
  go to the kernel as they are, which refuses unknown ones with
  `-EINVAL`
  (`compiler/tests/test_manifest_maps.py::test_update_flags_are_for_the_kernel`).
* `MAP_TYPE_ARRAY` (`2`), `MAP_TYPE_HASH` (`1`),
  `MAP_TYPE_LRU_HASH` (`9`), `MAP_TYPE_PERCPU_ARRAY` (`6`),
  `MAP_TYPE_PERCPU_HASH` (`5`), `MAP_KEY_SIZE` (`4`),
  `MAP_VALUE_SIZE` (`8`), `MAP_MAX_ENTRIES` (`1`),
  `MAP_MAX_ENTRIES_COMBINED` (`2`), `MAP_MAX_ENTRIES_N3` (`3`),
  `MAP_MAX_ENTRIES_N4` (`4`): declarative mirrors of the emitted
  map description; the emitted values are what the BTF proofs
  check.

Behavior per operation and kind is proven in the kernel at
the measured counts: hash kernel behavior ran at 4 entries
(suite) plus an independent 2-entry read-modify-write
consumer proof, the 1-entry hash shape is a load/unload
proof, and layout, BTF, and relocation proofs cover every
count at all 40 shapes (32 claimed; the 8 per-CPU-hash shapes
are implementation guards, unclaimed). The per-CPU-hash handle has no
kernel proof; `PercpuHashMap`, declared in the source, does
(`tests/kernel/test_corpus.py::test_programs_match_c`).
Proven: read-modify-write lifecycles
(41 to 42) with exact per-entry counts
(`tests/kernel/test_generalized_arrays.py::test_rmw_lifecycle_four_entries`,
`tests/kernel/test_generalized_arrays.py::test_rmw_exact_counts_four_entries`,
`tests/kernel/test_mojo_percpu.py::test_rmw_exact_counts_four_entries`,
`tests/kernel/test_hash_maps.py::test_lifecycle_init_run_observe`),
exact quiesced counts
(`tests/kernel/test_array_maps.py::test_exact_counts_after_quiescence`,
`tests/kernel/test_hash_maps.py::test_exact_counts_after_quiescence`),
first/last/invalid-key behavior per count with userspace key
walks
(`tests/kernel/test_generalized_arrays.py::test_first_last_walk_four_entries`,
`tests/kernel/test_array_maps.py::test_first_and_last_key`),
and hash miss/insert scoping, arbitrary-key iteration with exact
little-endian bytes, the entry budget, and size refusals
(`tests/kernel/test_hash_maps.py::test_miss_path_inserts_nothing`,
`tests/kernel/test_hash_maps.py::test_scoped_update_after_insert`,
`tests/kernel/test_hash_maps.py::test_iteration_set_and_bytes`,
`tests/kernel/test_hash_maps.py::test_budget_and_sizes_refused`).

There is deliberately no key-iteration wrapper: the kernel offers
no `map_get_next_key`-style from-program helper, and the
callback-based `for_each_map_elem` helper is outside this SDK's
scope, so from-program attempts are refused
(`tests/elf/test_map_contract.py::test_nextkey_attempt_refused`,
`tests/elf/test_map_contract.py::test_getnext_attempt_refused`,
`tests/ir/test_helper_lowering.py::test_from_bpf_getnext_refused`)
and programs walk entries with open-coded lookups. Out-of-bounds
value access is rejected by the kernel verifier at load, never
misdecoded
(`tests/kernel/test_array_maps.py::test_oob_rejected_by_verifier`,
`tests/kernel/test_hash_maps.py::test_oob_rejected_by_verifier`).

Ring-buffer maps are declared in the manifest (`map_type =
"ringbuf"`, no key/value vocabulary) and addressed through the
`mojobpf.events` handle below, never through this module's
key/value slots.

## `mojobpf.events`

Fixed-record ring-buffer output for the tracepoint event
program (added in surface 1.1). "Output" below is the
helper-130 copy path; the same module also carries the
explicit reserve/submit/discard vocabulary (helpers
131/132/133) for the reservation program. Each matching
`syscalls:sys_enter_getpid` event emits one 32-byte record; a
four-entry `ARRAY` state map holds the filter TID (entry 0), the
per-run attempt sequence (entry 1), and the successful/failed
output counts (entries 2/3). Userspace initializes all four
entries before attaching; the kernel program advances the
sequence on every attempt including failures, and exactly one of
the outcome counters per attempt.

The record ABI is little-endian with no padding
(`EVENT_RECORD_VERSION` = 1, `EVENT_RECORD_SIZE` = 32):

| Field | Type | Offset | Contents |
|---|---|---|---|
| version | u16 | 0 | `EVENT_RECORD_VERSION` |
| record_size | u16 | 2 | `EVENT_RECORD_SIZE` |
| tgid | u32 | 4 | thread-group ID |
| tid | u32 | 8 | thread ID (the filter identity) |
| cpu | u32 | 12 | CPU number |
| sequence | u64 | 16 | per-TID-per-run attempt sequence |
| monotonic_ns | u64 | 24 | monotonic clock |

The Mojo layout is proven byte-exact four ways (SDK source, C
reference struct, Mojo layout probe, adapted IR), the encoder's
stores cover all 32 bytes, and the program keeps no spill frame
(`tests/elf/test_event_struct.py::test_event_record_layout_proof`,
`tests/elf/test_event_struct.py::test_event_encoder_store_coverage`,
`tests/elf/test_event_struct.py::test_event_backend_frameless`).

* `event_slot()` / `event_version_slot()` /
  `event_size_slot()` / `event_tgid_slot()` / `event_tid_slot()`
  / `event_cpu_slot()` / `event_seq_slot()` /
  `event_time_slot()`: the 32-byte scratch buffer at `r10-64`
  plus one typed view per field. The views carry exactly the
  record offsets above, each once
  (`tests/ir/test_audit.py::test_event_field_offset_refused`).
* `bpf_get_current_pid_tgid() -> Int64` (helper 14),
  `bpf_ktime_get_ns() -> Int64` (helper 5),
  `bpf_get_smp_processor_id() -> Int64` (helper 8): the
  identity, clock, and CPU wrappers. Each exists only because
  its record field needs it; misspelled arities are refused
  (`tests/compile/test_subset_rejection.py::test_fixture_rejections`).
* `bpf_ringbuf_output(map_addr, data, size, flags) -> Int64`
  (helper 130): the copy-output wrapper, taking the size-tagged
  ring address, the prepared event slot, and the literal size 32
  with flags 0.
  Any other size or flags value is refused, never rewritten
  (`tests/compile/test_subset_rejection.py::test_fixture_rejections`).
* `bpf_ringbuf_reserve(map, size, flags) -> ReserveResult`
  (helper 131, added in surface 1.4): the reservation wrapper,
  taking the size-tagged ring address with the literal size 32
  and flags 0. The kernel lends a writable 32-byte reservation
  or null when the ring is full; any other size or flags value
  is refused, never rewritten
  (`tests/compile/test_subset_rejection.py::test_fixture_rejections`,
  `tests/compile/test_subset_rejection.py::test_genuine_reserve_size_refused`).
* `ReserveResult.is_null() -> Bool` /
  `ReserveResult.unsafe_reserve_ptr()` (added in surface 1.4):
  the null check and the checked conversion to the record
  pointer. Branch on `is_null` before converting; the verifier
  rejects any use that skips the check. Each reservation result
  converts exactly once
  (`tests/ir/test_audit.py::test_reserve_modules_pass_audit_and_validate`).
* `bpf_ringbuf_submit(data, flags) -> None` (helper 132) /
  `bpf_ringbuf_discard(data, flags) -> None` (helper 133, both
  added in surface 1.4): the two termini, each taking the record
  pointer with flags 0. Submit publishes exactly the reserved
  record; discard releases it unpublished. The kernel reports no
  status (both helpers return void), so there is nothing to
  branch on. A program holds at most one live reservation and
  one terminus: two reserves, two termini, a mixed terminus, a
  terminus on anything but the reservation record pointer, and
  any use after the terminus are all refused before the kernel
  sees the program
  (`tests/compile/test_subset_rejection.py::test_fixture_rejections`,
  `tests/ir/test_audit.py::test_reserve_terminus_mix_refused`,
  `tests/ir/test_audit.py::test_reserve_second_reserve_refused`,
  `tests/ir/test_audit.py::test_reserve_store_after_terminus_refused`,
  `tests/ir/test_audit.py::test_reserve_terminus_wrong_pointer_refused`,
  `tests/ir/test_audit.py::test_reserve_gep_after_terminus_refused`).

  Each reservation program commits to exactly one terminus:
  a submit program (reserve, fill, then submit) publishes its
  record, while a discard program (reserve, fill, then
  discard) releases it unpublished. The terminus is fixed per
  program, never chosen per event: a program containing both
  termini, even in mutually exclusive branches, is refused
  (MBPF307)
  (`tests/ir/test_audit.py::test_reserve_terminus_mix_refused`).
  Store coverage is textual, not per-path, and pins the
  canonical GEP spelling only: a branch-conditional store, or
  an extra pre-terminus store through a non-canonical alias of
  the record pointer, still builds, and an uncovered field
  publishes stale bytes on its path. Ownership still holds
  (one reserve plus one terminus on every path); the kernel
  accepts only in-bounds pre-terminus stores and rejects
  everything else, so the limitation is stale bytes at worst,
  consistent with copy-output, which pins no stores at all.
  Reserve when the fill logic needs the record address;
  copy-output when every event publishes unconditionally from
  a fixed scratch buffer. The submit and copy-output paths
  reconcile identically (`attempted=successful+failed`,
  `received=successful`); on the discard path `received=0`
  while entry 2 counts the released reservations
  (`tests/kernel/test_ringbuf_reserve.py::test_discard_publishes_nothing`).
  All paths share the same map pair and BTF; they differ only
  in where the record is staged and in the failure signal
  (null reservation vs nonzero status). Third parties build
  the reservation path through the installed package only
  (`tests/packaging/test_installed_package.py::test_projects_build`,
  `tests/packaging/test_installed_package.py::test_kernel_result_reserve`).
* `RingbufHandle.load(size)`: the ring-buffer map address tied
  to its size tag. Only `RINGBUF_SIZE_SMALL` (4096) and
  `RINGBUF_SIZE_LARGE` (131072) qualify; any other size is
  refused at the audit and at manifest validation
  (`tests/compile/test_subset_rejection.py::test_fixture_rejections`,
  `tests/unit/test_manifest.py::test_ringbuf_unqualified_size_refused`,
  `tests/unit/test_manifest.py::test_ringbuf_key_vocabulary_refused`,
  `tests/unit/test_manifest.py::test_ringbuf_value_vocabulary_refused`).
* `BPF_FUNC_get_current_pid_tgid` (`14`),
  `BPF_FUNC_ktime_get_ns` (`5`),
  `BPF_FUNC_get_smp_processor_id` (`8`),
  `BPF_FUNC_ringbuf_output` (`130`),
  `BPF_FUNC_ringbuf_reserve` (`131`),
  `BPF_FUNC_ringbuf_submit` (`132`),
  `BPF_FUNC_ringbuf_discard` (`133`, the three reservation IDs
  added in surface 1.4): the helper IDs the wrappers lower to.
  The twelve lowered copy-output emitter callees and their
  object bytes are exact, as are the thirteen lowered
  reservation emitter callees per terminus
  (`tests/ir/test_helper_lowering.py::test_event_lowered_callee_lines`,
  `tests/ir/test_helper_lowering.py::test_event_backend_conformance_bytes`,
  `tests/ir/test_helper_lowering.py::test_event_mir_call_model`,
  `tests/ir/test_helper_lowering.py::test_reserve_submit_lowered_callee_lines`,
  `tests/ir/test_helper_lowering.py::test_reserve_submit_backend_conformance_bytes`,
  `tests/ir/test_helper_lowering.py::test_reserve_submit_mir_call_model`,
  `tests/ir/test_helper_lowering.py::test_reserve_discard_lowered_callee_lines`,
  `tests/ir/test_helper_lowering.py::test_reserve_discard_backend_conformance_bytes`,
  `tests/ir/test_helper_lowering.py::test_reserve_discard_mir_call_model`).

The tool-side `mojobpf.events` decoder is independent of the
encoder (own constants, no shared code) and total over hostile
bytes: unsupported versions, bad lengths, and truncations raise
naming the defect, never an indexing or allocation error
(`tests/unit/test_event_decoder.py::test_fuzz_never_crashes_and_classifies`,
`tests/unit/test_event_decoder.py::test_unsupported_versions_rejected`).

End to end in the kernel: exact healthy accounting
(`attempted=successful=received=N`, contiguous sequences),
saturation with nonzero explicit loss on a stopped consumer
(`attempted=successful+failed`, `received=successful`), consumer
restart across SIGKILL with no kernel loss and exact position
resume, TGID and version mutants, and an independent C control
producer validating the observer
(`tests/kernel/test_tracepoint_events.py::test_healthy_exact_accounting`,
`tests/kernel/test_tracepoint_events.py::test_saturation_explicit_loss`,
`tests/kernel/test_tracepoint_events.py::test_crash_keeps_position_no_kernel_loss`,
`tests/kernel/test_tracepoint_events.py::test_tgid_mutant_zeroes_and_stale_reloads`,
`tests/kernel/test_tracepoint_events.py::test_v2_decoder_rejects_live_records`,
`tests/kernel/test_tracepoint_events.py::test_control_pattern_reproduced`).

End to end for reservations in the kernel: exact submit
accounting (`attempted=successful=received=N`, contiguous
sequences, so every reserve published exactly once), discard
runs draining zero records while consuming every discarded slot
(so every reserve discarded published nothing), saturation with
nonzero explicit null-reserve loss on a stopped consumer
(`attempted=released+failed`, `received=released` as the exact
successful prefix), and the four adversarial interleavings
(double submit, submit-then-discard, discard-then-submit,
use-after-discard) all rejected at load with pinned verifier
markers while the well-formed control loads and unloads
cleanly
(`tests/kernel/test_ringbuf_reserve.py::test_submit_publishes_exactly_once`,
`tests/kernel/test_ringbuf_reserve.py::test_discard_publishes_nothing`,
`tests/kernel/test_ringbuf_reserve.py::test_saturation_null_reserve_accounting`,
`tests/kernel/test_ringbuf_reserve.py::test_adversarial_interleavings_rejected`).

## `mojobpf.core`

CO-RE field vocabulary: exactly one relocated read plus one
optional-field existence check (added in surface 1.2). The
adapter expands each call into the backend's
preserve-access-index pattern, so `llc` emits genuine `.BTF`
type records and `.BTF.ext` relocation records that unmodified
`libbpf` resolves against the load target's BTF; the audit
admits exactly these two declarations, these two call shapes,
and one call of each per program
(`tests/core/test_core_audit.py::test_genuine_core_program_validates`,
`tests/core/test_core_object.py::test_core_relocations_independent`).

* `core_read_task_pid(value) -> UInt32`: the little-endian u32
  at `value + CO-RE(task_struct.pid)`, where the offset is the
  load target's `task_struct.pid` byte offset. `value` must be
  the checked-non-null map value pointer from the key-0 lookup;
  anything else is refused before the kernel
  (`tests/core/test_core_audit.py::test_bad_provenance_refused`).
* `core_exists_task_scx() -> Int32`: 1 when the load target's
  `task_struct` carries `scx`, 0 when it does not. It reads no
  memory. Callers must branch on the result: there is no
  spelling for reading the optional field itself, and the
  committed probe guards two distinct return arms on it
  (`tests/core/test_core_object.py::test_core_object_structure`,
  `tests/kernel/test_core_layouts.py::test_exists_bit_matches_lane_layout`).

The core program shape carries a single-entry array map with a
4096-byte opaque value (manifest `value_type = "bytes4096"`),
large enough to hold the relocated read on every supported
target; the build reconciles the declared value type and the
object's BTF value size before publication
(`tests/core/test_core_object.py::test_core_object_structure`,
`tests/compile/test_build_pipeline.py::test_core_value_size_mismatch_refused`).

End to end in the kernel: identical object bytes load on all
five release lanes (each with a recorded task_struct layout),
the relocated read observes each lane's marker at its own
offset, and each lane executes its own guard arm
(`tests/kernel/test_core_layouts.py::test_relocated_read_matches_lane_marker`,
`tests/kernel/test_core_layouts.py::test_exists_bit_matches_lane_layout`).

## `mojobpf.uprobe`

Controlled-uprobe register vocabulary: exactly the pinned x86-64
first-argument read (added in surface 1.5). A uprobe program's
context is the kernel's `struct pt_regs` at function entry, so
the first-argument register still holds the caller's first
argument when the program runs; the module exposes exactly that
word and nothing else
(`tests/ir/test_audit.py::test_uprobe_family_validates`).

* `uprobe_first_arg(ctx) -> Int64`: the probed call's first
  argument, read as `pt_regs` word 14 (`rdi` at byte 112) on
  x86-64. The frontend folds this spelling into one address
  computation plus one `i64` load, which is the only context
  access the uprobe program shape admits: another word, another
  width, a second read, or a context write is refused before the
  kernel
  (`tests/compile/test_subset_rejection.py::test_fixture_rejections`,
  `tests/compile/test_subset_rejection.py::test_genuine_uprobe_reg_refused`,
  `tests/compile/test_subset_rejection.py::test_genuine_uprobe_two_reads_refused`,
  `tests/ir/test_audit.py::test_uprobe_reg_width_rejected`).
* `UPROBE_CTX_RDI_WORD` (`14`), `UPROBE_CTX_RDI_BYTE` (`112`):
  the pinned word index and byte offset. They document the
  extraction; hand-written address computations at any other
  offset are refused identically
  (`tests/ir/test_audit.py::test_uprobe_reg_noinbounds_rejected`).

Register extraction is architecture-specific and explicit: x86-64
is proven, AArch64 register extraction is not claimed, and a
tracepoint is never presented as a portable uprobe. One build
holds one uprobe program; multi-probe graphs and mixed
uprobe/XDP builds are refused at manifest validation
(`tests/unit/test_manifest.py::test_two_uprobe_programs_refused`,
`tests/unit/test_manifest.py::test_uprobe_plus_xdp_program_refused`).

End to end in the kernel: the counter observes exactly the
probed calls with the extracted value matching an independent
oracle, mismatching calls are ignored, a probe on a never-called
symbol observes zero, and the object verifies only under the
uprobe profile
(`tests/kernel/test_uprobe_register.py::test_match_exact_with_oracle`,
`tests/kernel/test_uprobe_register.py::test_mismatch_zero_with_oracle`,
`tests/kernel/test_uprobe_register.py::test_never_called_zero`,
`tests/elf/test_uprobe_struct.py::test_uprobe_profile_gating`).
Third parties build the shape through the installed package only
(`tests/packaging/test_installed_package.py::test_projects_build`,
`tests/packaging/test_installed_package.py::test_kernel_result_uprobe`).

## Explicit non-claims

* CO-RE beyond the two pinned operations above is refused: other
  types, fields, and relocation kinds fail the audit, the
  inspection, or the loader with named diagnostics
  (`tests/core/test_core_audit.py::test_unknown_field_spelling_refused`,
  `tests/core/test_core_audit.py::test_guarded_optional_read_refused`,
  `tests/core/test_core_object.py::test_core_btfext_negatives_refused`,
  `tests/kernel/test_core_layouts.py::test_missing_field_fails_explicitly`).
* The limits below on shapes, map types and updates bind programs with
  map handles, not programs that declare their maps in the source.
* Program types and helpers beyond the proven shapes are outside
  the surface: XDP programs use helpers 1-3, the tracepoint
  counter adds helper 14, the tracepoint event program adds
  helpers 5, 8, and 130, the tracepoint reservation emitter
  adds helpers 131-133, the socket/TC network shapes add
  helpers 9 and 26, and the uprobe register counter uses
  helpers 1-2 with no helper-ID call and one pinned register
  read, each admitted only inside its own audited count vector;
  anything else fails closed
  (`tests/unit/test_artifact_publication.py::test_requires_gpl_unknown_inputs`,
  `tests/elf/test_map_contract.py::test_no_foreign_helper_or_map_kind_emitted`,
  `tests/compile/test_subset_rejection.py::test_fixture_rejections`).
* Only `ARRAY`, `PERCPU_ARRAY`, `HASH`, and `LRU_HASH`
  maps with `u32` keys, `u64` values, and 1-4 entries exist
  (hash only under the hash capability profile, LRU hash only
  under the LRU capability profile, per-CPU hash under no
  profile -- its id is unclaimed and refuses outright; the
  base profile still refuses all three keyed kinds), plus
  `RINGBUF` maps in the two qualified sizes for the event
  program and the single-entry `ARRAY` core map with its
  4096-byte opaque value; other sizes, other kinds, and other
  shapes are refused at manifest validation or the audit
  (`tests/unit/test_manifest.py::test_hash_map_type_refused`,
  `tests/unit/test_manifest.py::test_hash_profile_extends_base_with_hash_vocabulary`,
  `tests/unit/test_manifest.py::test_hash_profile_refuses_non_hash_kinds`,
  `tests/unit/test_manifest.py::test_lru_map_type_refused`,
  `tests/unit/test_manifest.py::test_lru_profile_extends_base_with_lru_vocabulary`,
  `tests/unit/test_manifest.py::test_lru_profile_refuses_non_lru_kinds`,
  `tests/unit/test_manifest.py::test_percpu_hash_map_type_refused`,
  `tests/unit/test_manifest.py::test_percpu_hash_profile_refused_until_supported`,
  `tests/unit/test_manifest.py::test_percpu_hash_manifest_refused_under_percpu_hash_profile`,
  `tests/unit/test_manifest.py::test_percpu_hash_profile_refuses_before_kind_checks`,
  `tests/compile/test_subset_rejection.py::test_fixture_rejections`).
* Only `BPF_ANY` updates lower; `BPF_NOEXIST`/`BPF_EXIST`
  spellings are refused, and there is no from-program iteration
  spelling (see the maps section for all five refusal proofs).
* Floating-point, multi-lane vectors, indirect calls, unwinding,
  allocation, and runtime calls have no SDK spelling and are
  rejected as a corpus with named codes
  (`tests/compile/test_subset_rejection.py::test_fixture_rejections`).
* A clean inspection report describes bytes only; it never claims
  the kernel will accept an object. Kernel acceptance is proven
  only by the in-kernel suites above, and the unsupported-shape
  negatives name the kernel verifier as their rejecting layer.
* The audit boundaries behind this surface live in the
  architecture document's [explicit non-claims](architecture.md#explicit-non-claims),
  which every SDK reader should read alongside this reference:
  the pointer-store check's fail-open on constant-expression
  store operands and its by-design blindness to comparison
  predicates bound every guarantee above.
* The SDK carries no compiler: Mojo and LLVM are external
  dependencies (see the installation documentation). The wheel
  ships no compiler binaries
  (`tests/packaging/test_wheel_contents.py::test_no_bundled_compiler`).
