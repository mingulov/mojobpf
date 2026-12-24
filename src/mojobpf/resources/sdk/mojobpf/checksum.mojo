# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Ones-complement checksum arithmetic.
#
# Add 16-bit words in network byte order to a 32-bit sum, for example words
# from `mojobpf.parse.load_u16_be`, then call `cksum_finalize`. The
# functions do not read the packet themselves.


@inline(.always)
def cksum_add(sum: UInt32, word: UInt16) -> UInt32:
    """Add one word in network order to the sum."""
    return sum + UInt32(word)


@inline(.always)
def cksum_fold(sum: UInt32) -> UInt16:
    """Fold the carries into 16 bits."""
    var folded = (sum & 0xFFFF) + (sum >> 16)
    folded = folded + (folded >> 16)
    return UInt16(folded & 0xFFFF)


@inline(.always)
def cksum_finalize(sum: UInt32) -> UInt16:
    """Fold and complement: the checksum to send."""
    return ~cksum_fold(sum)
