# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# The first argument of a probed function, x86-64 only.
#
# The context of a uprobe program is the `struct pt_regs` of the traced
# process. At function entry the first argument is in `rdi`, word 14.
# Needs the profile `linux-bpfel-v3-uprobe`.

comptime UPROBE_CTX_RDI_WORD = 14
comptime UPROBE_CTX_RDI_BYTE = 112


@inline(.always)
def uprobe_first_arg(ctx: MutPointer[UInt8, MutAnyOrigin]) -> Int64:
    """The first argument of the probed function (`rdi`)."""
    var words = ctx.unsafe_bitcast[UInt64]()
    return Int64(words[unsafe_offset=UPROBE_CTX_RDI_WORD])
