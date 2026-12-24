# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Count packets in a hash map declared in the manifest, and pass them all.
#
# Adds one to the value under key 0 and returns XDP_PASS (2). A hash map
# starts empty, so user space creates key 0; until then nothing is counted.
# Shows the 1.0 map handles: test the result of a lookup before use.

from mojobpf.helpers import bpf_map_lookup, bpf_map_update
from mojobpf.maps import BPF_ANY, HashHandle, key_slot, value_slot


@export
def xdp_entry(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    var key = key_slot()
    var found = bpf_map_lookup(HashHandle.load().addr, key)
    if found.is_null():
        return Int32(2)
    var slot = value_slot()
    var old = found.unsafe_value_ptr()[unsafe_offset=0]
    slot[unsafe_offset=0] = old + 1
    var key2 = key_slot()
    _ = bpf_map_update(HashHandle.load().addr, key2, slot, Int64(BPF_ANY))
    return Int32(2)
