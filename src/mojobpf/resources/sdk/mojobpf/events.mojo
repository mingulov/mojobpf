# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Ring buffer records, PID, clock and CPU number.
#
# A ring buffer is declared in the manifest, and so are all other maps of
# a program that uses one. `RingbufHandle.load(size)` names it.
#
# The record has 32 bytes, little-endian, without padding:
#
#   version:      u16 @ 0   = 1
#   record_size:  u16 @ 2   = 32
#   tgid:         u32 @ 4   process ID
#   tid:          u32 @ 8   thread ID
#   cpu:          u32 @ 12
#   sequence:     u64 @ 16  counts output attempts, so a gap is a lost record
#   monotonic_ns: u64 @ 24
#
# Fill every field before the output. `bpf_ringbuf_output` copies a
# finished record into the ring. `bpf_ringbuf_reserve` instead returns room
# in the ring: write the record there, then submit or discard it.

from std.ffi import external_call
from std.sys import inlined_assembly

# The record: version, size and the byte offset of each field.
comptime EVENT_RECORD_VERSION = 1
comptime EVENT_RECORD_SIZE = 32
comptime EVENT_OFF_VERSION = 0
comptime EVENT_OFF_RECORD_SIZE = 2
comptime EVENT_OFF_TGID = 4
comptime EVENT_OFF_TID = 8
comptime EVENT_OFF_CPU = 12
comptime EVENT_OFF_SEQUENCE = 16
comptime EVENT_OFF_MONOTONIC_NS = 24

# Ring buffer sizes in bytes: one page and 128 KiB.
comptime RINGBUF_SIZE_SMALL = 4096
comptime RINGBUF_SIZE_LARGE = 131072

# Kernel helper numbers.
comptime BPF_FUNC_ktime_get_ns = 5
comptime BPF_FUNC_get_smp_processor_id = 8
comptime BPF_FUNC_get_current_pid_tgid = 14
comptime BPF_FUNC_ringbuf_output = 130
comptime BPF_FUNC_ringbuf_reserve = 131
comptime BPF_FUNC_ringbuf_submit = 132
comptime BPF_FUNC_ringbuf_discard = 133


@fieldwise_init
struct EventRecord(ImplicitlyCopyable):
    """The 32-byte record as a Mojo value.

    In a kernel program, write the fields through `event_version_slot()`
    and the other functions below.
    """

    var version: UInt16
    var record_size: UInt16
    var tgid: UInt32
    var tid: UInt32
    var cpu: UInt32
    var sequence: UInt64
    var monotonic_ns: UInt64


@fieldwise_init
struct RingbufHandle(ImplicitlyCopyable):
    """The ring buffer of the manifest.

    `load(size)` takes the map's size in bytes, a constant that must equal
    `max_entries` in the manifest. Pass `.addr` to the ring buffer functions.
    """

    var addr: Int64

    @staticmethod
    @inline(.always)
    def load(size: Int64) -> Self:
        var addr = inlined_assembly[
            "r0 = mojobpf_map1 ll",
            Int64,
            constraints="={r0},~{memory}",
            has_side_effect=True,
        ]()
        var sized = inlined_assembly[
            "",
            Int64,
            constraints="=r,0,r",
            has_side_effect=False,
        ](addr, size)
        return Self(sized)


@inline(.always)
def event_slot() -> MutPointer[UInt8, MutAnyOrigin]:
    """Point to the 32-byte record on the stack.

    Every call, and every `event_*_slot` function, points into the same
    record.
    """
    return inlined_assembly[
        "r0 = r10\nr0 += -64",
        MutPointer[UInt8, MutAnyOrigin],
        constraints="={r0},~{memory}",
        has_side_effect=True,
    ]()


@inline(.always)
def event_version_slot() -> MutPointer[UInt16, MutAnyOrigin]:
    """Point to the `version` field of the record."""
    return inlined_assembly[
        "r0 = r10\nr0 += -64",
        MutPointer[UInt16, MutAnyOrigin],
        constraints="={r0},~{memory}",
        has_side_effect=True,
    ]()


@inline(.always)
def event_size_slot() -> MutPointer[UInt16, MutAnyOrigin]:
    """Point to the `record_size` field of the record."""
    return inlined_assembly[
        "r0 = r10\nr0 += -62",
        MutPointer[UInt16, MutAnyOrigin],
        constraints="={r0},~{memory}",
        has_side_effect=True,
    ]()


@inline(.always)
def event_tgid_slot() -> MutPointer[UInt32, MutAnyOrigin]:
    """Point to the `tgid` field of the record."""
    return inlined_assembly[
        "r0 = r10\nr0 += -60",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},~{memory}",
        has_side_effect=True,
    ]()


@inline(.always)
def event_tid_slot() -> MutPointer[UInt32, MutAnyOrigin]:
    """Point to the `tid` field of the record."""
    return inlined_assembly[
        "r0 = r10\nr0 += -56",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},~{memory}",
        has_side_effect=True,
    ]()


@inline(.always)
def event_cpu_slot() -> MutPointer[UInt32, MutAnyOrigin]:
    """Point to the `cpu` field of the record."""
    return inlined_assembly[
        "r0 = r10\nr0 += -52",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},~{memory}",
        has_side_effect=True,
    ]()


@inline(.always)
def event_seq_slot() -> MutPointer[UInt64, MutAnyOrigin]:
    """Point to the `sequence` field of the record."""
    return inlined_assembly[
        "r0 = r10\nr0 += -48",
        MutPointer[UInt64, MutAnyOrigin],
        constraints="={r0},~{memory}",
        has_side_effect=True,
    ]()


@inline(.always)
def event_time_slot() -> MutPointer[UInt64, MutAnyOrigin]:
    """Point to the `monotonic_ns` field of the record."""
    return inlined_assembly[
        "r0 = r10\nr0 += -40",
        MutPointer[UInt64, MutAnyOrigin],
        constraints="={r0},~{memory}",
        has_side_effect=True,
    ]()


@inline(.always)
def bpf_ringbuf_output(
    map_addr: Int64,
    data: MutPointer[UInt8, MutAnyOrigin],
    size: Int64,
    flags: Int64,
) -> Int64:
    """Copy `size` bytes at `data` into the ring buffer.

    `map_addr` is `RingbufHandle.load(size).addr`. Use 32 for the event
    record and 0 for `flags`. Returns 0, or a negative error code when the
    ring is full; then nothing is written.
    """
    return external_call["__mojobpf_ringbuf_output_v1", Int64](
        map_addr, data, size, flags
    )


@fieldwise_init
struct ReserveResult(ImplicitlyCopyable):
    """A reserved record, or nothing when the ring is full."""

    var raw: Int64

    @inline(.always)
    def is_null(self) -> Bool:
        return self.raw == 0

    @inline(.always)
    def unsafe_reserve_ptr(self) -> MutPointer[UInt8, MutAnyOrigin]:
        """The record as a byte pointer.

        Test `is_null()` first, and call this once for each record.
        """
        return inlined_assembly[
            "",
            MutPointer[UInt8, MutAnyOrigin],
            constraints="=r,0",
            has_side_effect=False,
        ](self.raw)


@inline(.always)
def bpf_ringbuf_reserve(
    map_addr: Int64,
    size: Int64,
    flags: Int64,
) -> ReserveResult:
    """Reserve a record of `size` bytes in the ring buffer.

    `size` is a constant from 1 to 512, 32 for the event record; `flags`
    is 0. Test `is_null()`, write through `unsafe_reserve_ptr()`, then
    call `bpf_ringbuf_submit` or `bpf_ringbuf_discard` once on every path.
    A program holds one reserved record at a time. Needs the profile
    `linux-bpfel-v3-reserve`.
    """
    var raw = external_call["__mojobpf_ringbuf_reserve_v1", Int64](
        map_addr, size, flags
    )
    return ReserveResult(raw)


@inline(.always)
def bpf_ringbuf_submit(
    data: MutPointer[UInt8, MutAnyOrigin],
    flags: Int64,
) -> None:
    """Publish a reserved record.

    The pointer must not be used afterwards. `flags` is normally 0.
    """
    _ = external_call["__mojobpf_ringbuf_submit_v1", Int64](data, flags)


@inline(.always)
def bpf_ringbuf_discard(
    data: MutPointer[UInt8, MutAnyOrigin],
    flags: Int64,
) -> None:
    """Drop a reserved record without publishing it.

    The pointer must not be used afterwards. `flags` is normally 0.
    """
    _ = external_call["__mojobpf_ringbuf_discard_v1", Int64](data, flags)


@inline(.always)
def bpf_ktime_get_ns() -> Int64:
    """Monotonic clock in nanoseconds."""
    return external_call["__mojobpf_ktime_get_ns_v1", Int64]()


@inline(.always)
def bpf_get_smp_processor_id() -> Int64:
    """Number of the current CPU, in the low 32 bits."""
    return external_call["__mojobpf_get_smp_processor_id_v1", Int64]()


@inline(.always)
def bpf_get_current_pid_tgid() -> Int64:
    """Process ID (high 32 bits) and thread ID (low 32 bits)."""
    return external_call["__mojobpf_get_pid_tgid_v1", Int64]()
