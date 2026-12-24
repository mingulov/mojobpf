# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Ethernet header fields, with one optional VLAN tag.
#
# Bytes 12 and 13 hold the EtherType, or 0x8100 on a tagged frame. A tagged
# frame has the tag control field at bytes 14 and 15 and the inner
# EtherType at bytes 16 and 17.
#
# The functions return the fields in host order, so compare them with
# ordinary protocol numbers, such as 0x0800 for IPv4. Check the length
# first: 14 bytes, or 18 for a tagged frame.

from mojobpf.packet import load_u16_le


@inline(.always)
def load_u16_be(base: MutPointer[UInt8, MutAnyOrigin], off: Int) -> UInt16:
    """Read a 16-bit field in network byte order. Check `off + 2` bytes first."""
    var raw = load_u16_le(base, off)
    return (raw << 8) | (raw >> 8)


@inline(.always)
def outer_ethertype(base: MutPointer[UInt8, MutAnyOrigin]) -> UInt16:
    """Bytes 12 and 13: the EtherType or the VLAN tag. Check 14 bytes first."""
    return load_u16_be(base, 12)


@inline(.always)
def vlan_tci(base: MutPointer[UInt8, MutAnyOrigin]) -> UInt16:
    """The tag control field. Check 16 bytes first."""
    return load_u16_be(base, 14)


@inline(.always)
def inner_ethertype(base: MutPointer[UInt8, MutAnyOrigin]) -> UInt16:
    """The EtherType of a tagged frame. Check 18 bytes first."""
    return load_u16_be(base, 16)


@inline(.always)
def vlan_id(tci: UInt16) -> UInt16:
    """The VLAN identifier: the low 12 bits of the tag control field."""
    return tci & 0x0FFF


@inline(.always)
def is_vlan_tag(field12: UInt16) -> Bool:
    """True if the field of bytes 12 and 13 is the VLAN tag 0x8100."""
    return field12 == 0x8100
