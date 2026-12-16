# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Read the program metadata of the MojoBPF XDP counter. Never load or attach."""

from std.os import getenv
from std.pathlib import Path
from std.sys import argv, exit

from libbpf_mojo.object import Object


def main() raises:
    var args = argv()
    if len(args) != 2:
        print("usage: inspect_counter xdp_counter.bpf.o")
        exit(2)

    var elf = List[UInt8]()
    try:
        elf = Path(args[1]).read_bytes()
    except:
        print("cannot read input")
        exit(2)

    try:
        var obj = Object.open_with_lib(Span(elf), getenv("LMB_NATIVE_LIB"))
        var view = obj.program(String("xdp_entry"))
        # The view retains its own reference. Release the original owner first.
        obj.release()
        var info = view.info()
        view.close()
        if info.prog_type != 6 or info.insn_count == 0:
            print("expected a nonempty XDP program")
            exit(4)
        print(
            "xdp_entry: type=",
            info.prog_type,
            " instructions=",
            info.insn_count,
            sep="",
        )
    except e:
        print("object error: domain=", e.domain, " code=", e.code, sep="")
        exit(3)
