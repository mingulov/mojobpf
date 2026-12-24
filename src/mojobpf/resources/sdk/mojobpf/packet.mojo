# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# XDP packet bounds, length checks and loads.
#
# Check the length before every read, or the kernel refuses the program:
# `packet_short(frame, need)` for bytes from the start of the packet, or
# `addr_short(addr, frame, size)` for bytes at a computed address. Then
# make the pointer with `packet_base` from the address that you checked:
# the kernel remembers the check for that computation only.
#
# The loads of 2 and 4 bytes work at any alignment.

from std.sys import inlined_assembly

comptime XDP_DROP = 1
comptime XDP_PASS = 2
comptime GUARD_ACTION = XDP_DROP


@fieldwise_init
struct XdpCtx(ImplicitlyCopyable):
    """The start and end of the packet, from the XDP context."""

    var data: UInt32
    var data_end: UInt32
    var data_meta: UInt32

    @staticmethod
    @inline(.always)
    def from_ctx(ctx: MutPointer[UInt8, MutAnyOrigin]) -> Self:
        """Read `data`, `data_end` and `data_meta`."""
        var words = ctx.unsafe_bitcast[UInt32]()
        return Self(
            words[unsafe_offset=0],
            words[unsafe_offset=1],
            words[unsafe_offset=2],
        )


@inline(.always)
def packet_short(ctx: XdpCtx, need: UInt64) -> Bool:
    """True if the packet has fewer than `need` bytes."""
    # Add, do not subtract: `end - start` wraps when the start is past
    # the end, and the check would pass.
    return UInt64(ctx.data) + need > UInt64(ctx.data_end)


@inline(.always)
def packet_len(ctx: XdpCtx) -> UInt64:
    """The number of bytes in the packet."""
    return UInt64(ctx.data_end) - UInt64(ctx.data)


@inline(.always)
def packet_addr(ctx: XdpCtx, off: UInt64) -> UInt64:
    """The address of byte `off`. Check it before you read there."""
    return UInt64(ctx.data) + off


@inline(.always)
def addr_short(addr: UInt64, ctx: XdpCtx, size: UInt64) -> Bool:
    """True if `size` bytes at `addr` do not fit in the packet."""
    return addr + size > UInt64(ctx.data_end)


@inline(.always)
def packet_base(addr: UInt64) -> MutPointer[UInt8, MutAnyOrigin]:
    """A checked address as a byte pointer.

    Call it on the very address that you checked.
    """
    return inlined_assembly[
        "",
        MutPointer[UInt8, MutAnyOrigin],
        constraints="=r,0",
        has_side_effect=False,
    ](Int(addr))


@inline(.always)
def load_u8(base: MutPointer[UInt8, MutAnyOrigin], off: Int) -> UInt8:
    """Read the byte at `off`. Check the length first."""
    return base[unsafe_offset=off]


@inline(.always)
def load_u16_le(base: MutPointer[UInt8, MutAnyOrigin], off: Int) -> UInt16:
    """Read two bytes, little-endian. Check the length first."""
    var lo = UInt16(base[unsafe_offset=off])
    var hi = UInt16(base[unsafe_offset=off + 1])
    return lo | (hi << 8)


@inline(.always)
def load_u32_le(base: MutPointer[UInt8, MutAnyOrigin], off: Int) -> UInt32:
    """Read four bytes, little-endian. Check the length first."""
    var b0 = UInt32(base[unsafe_offset=off])
    var b1 = UInt32(base[unsafe_offset=off + 1])
    var b2 = UInt32(base[unsafe_offset=off + 2])
    var b3 = UInt32(base[unsafe_offset=off + 3])
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)


@fieldwise_init
struct Cursor[O: MutOrigin, //](ImplicitlyCopyable):
    """A position in the packet."""

    var base: MutPointer[UInt8, Self.O]
    var off: Int

    @inline(.always)
    def advance(self, step: Int) -> Self:
        """The position `step` bytes further."""
        return Self(self.base, self.off + step)

    @inline(.always)
    def u8(self) -> UInt8:
        """Read the byte at this position. Check the length first."""
        return self.base[unsafe_offset=self.off]

    @inline(.always)
    def u8_at(self, k: Int) -> UInt8:
        """Read the byte `k` bytes further. Check the length first."""
        return self.base[unsafe_offset=self.off + k]
