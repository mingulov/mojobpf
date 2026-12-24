# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Run one BPF object in userspace and read its maps back.

The compile lane may not load programs, but it can still check what a
built object computes. This interpreter executes the program section of
an object over synthetic packets, with every map the object's own BTF
declares, and exposes return values and map contents for comparison
with an expected model.

It is a test oracle and not a verifier: it says nothing about whether
the kernel would load the object. What it does refuse are reads and
writes outside the packet, context, stack and map values, and every use
of something the program never set: a stack byte, by a load or by a
helper, and a register, r0 at the exit included. Per-CPU maps behave as
on one CPU.
"""

import struct
from pathlib import Path

from mojobpf.elf_reader import SHT_REL, SHT_SYMTAB, parse_elf, section_bytes
from mojobpf.inspect import (
    object_map_key_sizes,
    object_map_specs,
    object_map_value_sizes,
)

U64 = (1 << 64) - 1
HASH, ARRAY, PERCPU_HASH, PERCPU_ARRAY, LRU_HASH = 1, 2, 5, 6, 9
STACK_SIZE = 512
FRAMES = 8
# What the stack holds before the program runs. It looks like a kernel
# address, which is what a program must never hand out.
OLD_STACK = 0xFF88_8881_1234_5680
STEP_LIMIT = 200_000
CONTEXT, STACK, PACKET, VALUES, MAPS = (
    0x1000, 0x2000, 0x10000, 0x1000000, 0x7F000000
)
VALUE_STRIDE = 0x1000
EINVAL, ENOENT, E2BIG, EEXIST = 22, 2, 7, 17
PID_TGID = (77 << 32) | 78
KTIME = 123456789


class Fault(AssertionError):
    """The program did something the kernel would refuse."""


def _signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


class Machine:
    """One loaded object: its code, its maps and their contents."""

    def __init__(self, path, section="xdp"):
        elf = parse_elf(Path(path).read_bytes(), str(path))
        program = next(s for s in elf.sections if s.name == section)
        code = section_bytes(elf, program)
        # Functions that are not inlined are in .text; put them behind
        # the program, as a loader does.
        text = next((s for s in elf.sections if s.name == ".text"), None)
        starts = {program.index: 0}
        if text is not None and text.index != program.index:
            starts[text.index] = len(code) // 8
            code += section_bytes(elf, text)
        self.code = [
            struct.unpack_from("<BBhi", code, at)
            for at in range(0, len(code), 8)
        ]
        self.map_loads, self.calls = {}, {}
        table = next(s for s in elf.sections if s.type == SHT_SYMTAB)
        assert elf.symbols and table.entsize in (0, 24)
        for relocations in elf.sections:
            if relocations.type != SHT_REL or (
                relocations.info not in starts
            ):
                continue
            data = section_bytes(elf, relocations)
            for at in range(0, len(data), 16):
                offset, info = struct.unpack_from("<QQ", data, at)
                at_code = starts[relocations.info] + offset // 8
                symbol = elf.symbols[info >> 32]
                op, _, _, immediate = self.code[at_code]
                if op == 0x85:
                    start = starts[symbol.shndx] + symbol.value // 8
                    self.calls[at_code] = start + immediate + 1
                else:
                    self.map_loads[at_code] = symbol.name
        keys = object_map_key_sizes(str(path))
        values = object_map_value_sizes(str(path))
        self.facts = {
            name: (kind, keys[name], values[name], entries)
            for name, kind, entries in object_map_specs(str(path))
        }
        self.names = sorted(self.facts)
        self.values = {}
        self.maps = {name: {} for name in self.names}
        for name, (kind, _, size, entries) in self.facts.items():
            if kind in (ARRAY, PERCPU_ARRAY):
                for index in range(entries):
                    self.insert(name, struct.pack("<I", index), bytes(size))
        self.steps = 0

    def refused_back_edge(self):
        """The edge for which check_cfg() of Linux 6.6 refuses the program.

        That check walks the code depth first, the next instruction before
        the jump target. Only a jump may lead back to an instruction that is
        still on the path; running on into one is refused. Linux 6.12 and
        later take both. Returns (from, to), or None if there is no such edge.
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

    def _edges(self, at):
        """Where control goes from here, and whether a jump takes it there."""
        op, registers, offset, immediate = self.code[at]
        if op & 7 not in (5, 6):
            return [(at + 1, False)]
        if op == 0x95:
            return []
        if op == 0x85:
            called = self.calls.get(at, at + 1 + immediate)
            return [(at + 1, False)] + [(called, True)] * (registers >> 4)
        if op >> 4 == 0:
            return [(at + 1 + (immediate if op == 0x06 else offset), True)]
        return [(at + 1, True), (at + 1 + offset, True)]

    def insert(self, name, key, value):
        address = VALUES + VALUE_STRIDE * len(self.values)
        self.values[address] = bytearray(value)
        self.maps[name][key] = address

    def read_map(self, name):
        """Map contents as {key: value}, both as unsigned integers."""
        return {
            int.from_bytes(key, "little"):
                int.from_bytes(self.values[address], "little")
            for key, address in self.maps[name].items()
        }

    def nonzero(self, name):
        return {k: v for k, v in self.read_map(name).items() if v}

    def _region(self, address, size):
        for base, memory in (
            (PACKET, self.packet),
            (CONTEXT, self.context),
            *((base, memory) for base, memory, _ in self.frames),
        ):
            if base <= address and address + size <= base + len(memory):
                return memory, address - base
        base = address - address % VALUE_STRIDE
        memory = self.values.get(base)
        if memory is None or address - base + size > len(memory):
            raise Fault("access to %#x, %d bytes" % (address, size))
        return memory, address - base

    def _read(self, address, size):
        memory, at = self._region(address, size)
        for _, stack, written in self.frames:
            if memory is stack and not all(written[at:at + size]):
                raise Fault("read of stack bytes that were never written")
        return bytes(memory[at:at + size])

    def _write(self, address, data):
        memory, at = self._region(address, len(data))
        if memory is self.context:
            raise Fault("write to the context")
        memory[at:at + len(data)] = data
        for _, stack, written in self.frames:
            if memory is stack:
                written[at:at + len(data)] = b"\1" * len(data)

    def _enter(self):
        """Give the function that starts now its stack; return its end."""
        if len(self.frames) == FRAMES:
            raise Fault("more than %d nested calls" % FRAMES)
        end = STACK + 2 * STACK_SIZE * len(self.frames)
        self.frames.append((
            end - STACK_SIZE,
            bytearray(struct.pack("<Q", OLD_STACK) * (STACK_SIZE // 8)),
            bytearray(STACK_SIZE),
        ))
        return end

    def _helper(self, number, r):
        if number == 5:
            return KTIME
        if number == 8:
            return 0
        if number == 14:
            return PID_TGID
        if number not in (1, 2, 3):
            raise Fault("helper %d is not modelled" % number)
        if not MAPS <= self._set(r, 1) < MAPS + len(self.names):
            raise Fault("helper %d without a map in r1" % number)
        name = self.names[r[1] - MAPS]
        kind, key_size, value_size, entries = self.facts[name]
        key, table = self._read(self._set(r, 2), key_size), self.maps[name]
        array = kind in (ARRAY, PERCPU_ARRAY)
        if number == 1:
            return table.get(key, 0)
        if number == 3:
            if array:
                return -EINVAL & U64
            return 0 if table.pop(key, None) else -ENOENT & U64
        value = self._read(self._set(r, 3), value_size)
        flags = self._set(r, 4)
        if flags > 2:
            return -EINVAL & U64
        if key in table:
            if flags == 1:
                return -EEXIST & U64
            self.values[table[key]][:] = value
            return 0
        if array:
            return -E2BIG & U64
        if flags == 2:
            return -ENOENT & U64
        if len(table) >= entries:
            if kind != LRU_HASH:
                return -E2BIG & U64
            table.pop(next(iter(table)))
        self.insert(name, key, value)
        return 0

    def run(self, packet=b"", context=None):
        """Execute once and return the low 32 bits of r0."""
        self.packet = bytearray(packet)
        self.context = bytearray(
            struct.pack("<6I", PACKET, PACKET + len(packet), PACKET, 1, 0, 0)
            if context is None else context
        )
        self.frames, callers = [], []
        r = [None] * 11
        r[1], r[10] = CONTEXT, self._enter()
        at, steps = 0, 0
        while True:
            steps += 1
            if steps > STEP_LIMIT:
                raise Fault("no exit after %d instructions" % STEP_LIMIT)
            op, registers, offset, immediate = self.code[at]
            dst, src, at = registers & 15, registers >> 4, at + 1
            family = op & 7
            if op == 0x95:
                if callers:
                    # A void function may leave r0 unset; using it faults.
                    at, saved = callers.pop()
                    self.frames.pop()
                    r = [r[0]] + [None] * 5 + saved
                    continue
                self.steps += steps
                return self._set(r, 0) & 0xFFFFFFFF
            if op == 0x85 and src:
                callers.append((at, r[6:]))
                at = self.calls.get(at - 1, at + immediate)
                r = [None] + r[1:6] + [None] * 4 + [self._enter()]
            elif op == 0x85:
                r[:6] = [self._helper(immediate, r)] + [None] * 5
            elif op == 0x18:
                if at - 1 in self.map_loads:
                    r[dst] = MAPS + self.names.index(self.map_loads[at - 1])
                else:
                    high = self.code[at][3] & 0xFFFFFFFF
                    r[dst] = high << 32 | immediate & 0xFFFFFFFF
                at += 1
            elif family in (4, 7):
                left = 0 if op >> 4 == 11 else self._set(r, dst)
                right = self._set(r, src) if op & 8 and op >> 4 != 13 else 0
                r[dst] = self._alu(op, left, right, immediate)
            elif family in (5, 6):
                left = 0 if op >> 4 == 0 else self._set(r, dst)
                right = self._set(r, src) if op & 8 else 0
                if self._taken(op, left, right, immediate):
                    at += immediate if op == 0x06 else offset
            else:
                self._memory(op, r, dst, src, offset, immediate)

    @staticmethod
    def _set(r, number):
        if r[number] is None:
            raise Fault("use of r%d, which was never set" % number)
        return r[number]

    @staticmethod
    def _alu(op, left, right, immediate):
        bits = 64 if op & 7 == 7 else 32
        mask, code = (1 << bits) - 1, op >> 4
        if code == 13:
            data = (left & (1 << immediate) - 1).to_bytes(
                immediate // 8, "little"
            )
            return int.from_bytes(data, "big" if op & 8 else "little")
        a, b = left & mask, (right if op & 8 else immediate) & mask
        shift = b & (bits - 1)
        return {
            0: lambda: a + b,
            1: lambda: a - b,
            2: lambda: a * b,
            3: lambda: a // b if b else 0,
            4: lambda: a | b,
            5: lambda: a & b,
            6: lambda: a << shift,
            7: lambda: a >> shift,
            8: lambda: -a,
            9: lambda: a % b if b else a,
            10: lambda: a ^ b,
            11: lambda: b,
            12: lambda: _signed(a, bits) >> shift,
        }[code]() & mask

    @staticmethod
    def _taken(op, left, right, immediate):
        code = op >> 4
        if code == 0:
            return True
        bits = 64 if op & 7 == 5 else 32
        mask = (1 << bits) - 1
        a, b = left & mask, (right if op & 8 else immediate) & mask
        x, y = _signed(a, bits), _signed(b, bits)
        return {
            1: a == b, 2: a > b, 3: a >= b, 4: bool(a & b), 5: a != b,
            6: x > y, 7: x >= y, 10: a < b, 11: a <= b, 12: x < y,
            13: x <= y,
        }[code]

    def _memory(self, op, r, dst, src, offset, immediate):
        size = {0x00: 4, 0x08: 2, 0x10: 1, 0x18: 8}[op & 0x18]
        family, mode = op & 7, op >> 5
        if mode != 3:
            raise Fault("memory mode %d is not modelled" % mode)
        if family == 1:
            data = self._read(self._set(r, src) + offset, size)
            r[dst] = int.from_bytes(data, "little")
            return
        value = self._set(r, src) if family == 3 else immediate
        self._write(
            self._set(r, dst) + offset,
            (value & (1 << 8 * size) - 1).to_bytes(size, "little"),
        )
