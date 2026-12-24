# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Map and socket buffer helpers as plain calls.
#
# The map functions take `.load().addr` of a map handle and keys and values
# from `mojobpf.maps` slots. Test every result: `is_null()` after a lookup,
# the status after the others. A program that walks a map looks up its keys
# one by one.

from std.ffi import external_call
from std.sys import inlined_assembly

comptime BPF_FUNC_map_lookup_elem = 1
comptime BPF_FUNC_map_update_elem = 2
comptime BPF_FUNC_map_delete_elem = 3
comptime BPF_FUNC_skb_load_bytes = 26
comptime BPF_FUNC_skb_store_bytes = 9


@fieldwise_init
struct LookupResult(ImplicitlyCopyable):
    """The result of a map lookup: a value, or nothing."""

    var raw: Int64

    @inline(.always)
    def is_null(self) -> Bool:
        return self.raw == 0

    @inline(.always)
    def unsafe_value_ptr(self) -> MutPointer[UInt64, MutAnyOrigin]:
        """The stored value. Test `is_null()` first."""
        return inlined_assembly[
            "",
            MutPointer[UInt64, MutAnyOrigin],
            constraints="=r,0",
            has_side_effect=False,
        ](self.raw)


@inline(.always)
def bpf_map_lookup(
    map_addr: Int64, key: MutPointer[UInt32, MutAnyOrigin]
) -> LookupResult:
    """Look up `key` in the map at `map_addr`. Test the result."""
    var raw = external_call["__mojobpf_lookup_v1", Int64](map_addr, key)
    return LookupResult(raw)


@inline(.always)
def bpf_map_update(
    map_addr: Int64,
    key: MutPointer[UInt32, MutAnyOrigin],
    value: MutPointer[UInt64, MutAnyOrigin],
    flags: Int64,
) -> Int64:
    """Store `value` at `key`; return 0 or a negative error code.

    `flags` is `BPF_ANY`, `BPF_NOEXIST` or `BPF_EXIST`.
    """
    return external_call["__mojobpf_update_v1", Int64](
        map_addr, key, value, flags
    )


@inline(.always)
def bpf_map_delete(
    map_addr: Int64, key: MutPointer[UInt32, MutAnyOrigin]
) -> Int64:
    """Delete `key`; return 0 or a negative error code.

    It always fails on an array or a per-CPU array.
    """
    return external_call["__mojobpf_delete_elem_v1", Int64](
        map_addr, key
    )


@inline(.always)
def bpf_skb_load_bytes(
    ctx: MutPointer[UInt8, MutAnyOrigin],
    offset: Int32,
    to: MutPointer[UInt32, MutAnyOrigin],
    length: Int32,
) -> Int64:
    """Copy `length` packet bytes at `offset` into `to`.

    For socket filter and TC programs. `to` is a local variable, and
    `length` is at least 1 and stays inside it. Returns 0, or a negative
    error code, for example when the packet is too short.
    """
    return external_call["__mojobpf_skb_load_bytes_v1", Int64](
        ctx, offset, to, length
    )


@inline(.always)
def bpf_skb_store_bytes(
    ctx: MutPointer[UInt8, MutAnyOrigin],
    offset: Int32,
    src: MutPointer[UInt32, MutAnyOrigin],
    length: Int32,
    flags: Int64,
) -> Int64:
    """Copy `length` bytes from `src` into the packet at `offset`.

    For socket filter and TC programs. `src` is a local variable that has
    been set, `length` is at least 1 and stays inside it, and `flags` is 0.
    Returns 0 or a negative error code.
    """
    return external_call["__mojobpf_skb_store_bytes_v1", Int64](
        ctx, offset, src, length, flags
    )
