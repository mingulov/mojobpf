# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""One rule of the kernel's control-flow check, applied to a BPF object.

Linux 6.6 lets only a jump lead back to the start of a loop. If the last
instruction of a loop runs on into the first one, check_cfg() refuses the
program with "back-edge from insn X to Y". Linux 6.12 and later accept it.

This is only that part of check_cfg(). The check also refuses instructions
that no path reaches and jumps out of the program; those are not reported.

Standard library only.
"""

from __future__ import annotations

import struct

from .elf_reader import (
    SHT_REL,
    Elf,
    ElfError,
    parse_elf,
    section_bytes,
)

CALL, EXIT, GOTO_LONG = 0x85, 0x95, 0x06
STT_FUNC = 2


class Program:
    """The code of one program section and what its relocations name.

    Functions that are not inlined are in ``.text``; they stand behind the
    program, as a loader puts them. ``calls`` maps a call to the instruction
    it goes to, ``map_loads`` a map address to the map's name.
    ``function_addresses`` has the instructions that load the address of a
    function.
    """

    def __init__(self, elf: Elf, section: str) -> None:
        found = [s for s in elf.sections if s.name == section]
        found += [
            s for s in elf.sections if s.name == ".text" and s not in found
        ]
        if not found or found[0].name != section:
            raise ElfError("MBPF402", "no section %r" % section, section)
        starts, image = {}, b""
        for part in found:
            starts[part.index] = len(image) // 8
            image += section_bytes(elf, part)
        image = image[:len(image) - len(image) % 8]
        self.code = list(struct.iter_unpack("<BBhi", image))
        self.calls: dict[int, int] = {}
        self.map_loads: dict[int, str] = {}
        self.function_addresses: set[int] = set()
        for relocations in elf.sections:
            if relocations.type != SHT_REL or relocations.info not in starts:
                continue
            data = section_bytes(elf, relocations)
            for offset, info in struct.iter_unpack(
                "<QQ", data[:len(data) - len(data) % 16]
            ):
                at = starts[relocations.info] + offset // 8
                symbol = info >> 32
                if at >= len(self.code) or symbol >= len(elf.symbols):
                    continue
                self._relocate(at, elf.symbols[symbol], starts)
        self.functions = sorted(
            (starts[s.shndx] + s.value // 8, s.name)
            for s in elf.symbols
            if s.type == STT_FUNC and s.shndx in starts
        )

    def _relocate(self, at, symbol, starts) -> None:
        op, _, _, immediate = self.code[at]
        if op != CALL:
            self.map_loads[at] = symbol.name
            if symbol.shndx in starts:
                self.function_addresses.add(at)
        elif symbol.shndx in starts:
            start = starts[symbol.shndx] + symbol.value // 8
            self.calls[at] = start + immediate + 1

    def function_at(self, at: int) -> str:
        """The name of the function that holds this instruction."""
        names = [name for start, name in self.functions if start <= at]
        return names[-1] if names else ""

    def refused_back_edge(self) -> tuple[int, int] | None:
        """The first edge (from, to) for which Linux 6.6 refuses the program.

        Like the kernel, this walks the code depth first, the next
        instruction before the jump target. An edge that is not a jump may
        not lead to an instruction that is still on the path.
        """
        on_path, done, walk = set(), set(), [(0, None)]
        while walk:
            at, edges = walk.pop()
            if edges is None:
                on_path.add(at)
                edges = iter(self._edges(at))
            for to, is_jump in edges:
                if to in on_path and not is_jump:
                    return at, to
                if to not in on_path and to not in done:
                    walk += [(at, edges), (to, None)]
                    break
            else:
                on_path.discard(at)
                done.add(at)
        return None

    def _edges(self, at: int) -> list[tuple[int, bool]]:
        """Where control goes from here, and whether a jump takes it there."""
        if not 0 <= at < len(self.code):
            return []
        op, registers, offset, immediate = self.code[at]
        if op & 7 not in (5, 6):
            return [(at + 1, False)]
        if op == EXIT:
            return []
        if op == CALL:
            # Source register 1 marks a call to a function of the program.
            called = self.calls.get(at, at + 1 + immediate)
            return [(at + 1, False)] + [(called, True)] * (registers >> 4 == 1)
        if op >> 4 == 0:
            long = op == GOTO_LONG
            return [(at + 1 + (immediate if long else offset), True)]
        return [(at + 1, True), (at + 1 + offset, True)]


def read_program(image: bytes, path: str, section: str) -> Program:
    """Decode one program of an object; raises :class:`ElfError`."""
    return Program(parse_elf(image, path), section)
