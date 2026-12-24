# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Kernel fields whose place differs between kernels (CO-RE).
#
# Each operation becomes one relocation record in `.BTF.ext`. libbpf reads
# the record while it loads the program and puts in what the running kernel
# has: the offset of a field, or whether the field exists.
#
# * `core_read_task_pid` reads the u32 at the offset of `task_struct.pid` in
#   a map value. The value must be large enough for that offset on every
#   kernel you load the program on; 4096 bytes are. The kernel checks the
#   final offset.
# * `core_exists_task_scx` says whether `task_struct` has the member `scx`.
#
# A program may use both, as often as it likes, and needs `core = true` and
# the profile `linux-bpfel-v3-core` in its manifest.

from std.ffi import external_call

from mojobpf.maps import MapValue


@inline(.always)
def core_read_task_pid(
    value: MutPointer[UInt64, MutAnyOrigin],
) -> UInt32:
    """Read `task_struct.pid` through `value` at its relocated offset.

    Returns the little-endian u32 at `value + CO-RE(task_struct.pid)`.
    `value` is the start of a map value, after the null check of its lookup.
    """
    return external_call["__mojobpf_core_read_task_pid_v1", UInt32](value)


@inline(.always)
def core_read_task_pid[
    V: TrivialRegisterPassable
](value: MapValue[V]) -> UInt32:
    """Read `task_struct.pid` from the result of a lookup.

    For a map declared in the source. Test `value` first.
    """
    return core_read_task_pid(
        MutPointer[V, MutAnyOrigin](to=value[]).unsafe_bitcast[UInt64]()
    )


@inline(.always)
def core_exists_task_scx() -> Int32:
    """Report whether the load target's `task_struct` has `scx`.

    Returns 1 when the member exists, 0 when it does not. No operation reads
    the member itself.
    """
    return external_call["__mojobpf_core_exists_task_scx_v1", Int32]()
