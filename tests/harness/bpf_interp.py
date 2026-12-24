# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Run one BPF object in userspace and read its maps back.

The compile lane may not load programs, but it can still check what a
built object computes. This interpreter executes the program section of
an object over synthetic packets, with every map the object's own BTF
declares, and exposes return values and map contents for comparison
with an expected model.

It is a test oracle and not a verifier: it says nothing about whether
the kernel would load the object. What it does refuse are reads and
writes outside the packet, context, stack and map values, and reads of
stack bytes the program never wrote. Per-CPU maps behave as on one CPU.
"""

import random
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
        self.code = [
            struct.unpack_from("<BBhi", code, at)
            for at in range(0, len(code), 8)
        ]
        self.map_loads = {}
        table = next(s for s in elf.sections if s.type == SHT_SYMTAB)
        assert elf.symbols and table.entsize in (0, 24)
        for relocations in elf.sections:
            if relocations.type != SHT_REL or (
                relocations.info != program.index
            ):
                continue
            data = section_bytes(elf, relocations)
            for at in range(0, len(data), 16):
                offset, info = struct.unpack_from("<QQ", data, at)
                self.map_loads[offset // 8] = elf.symbols[info >> 32].name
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
                    self._insert(name, struct.pack("<I", index), bytes(size))
        self.steps = 0

    def _insert(self, name, key, value):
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
            (STACK - STACK_SIZE, self.stack),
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
        if memory is self.stack and not all(self.written[at:at + size]):
            raise Fault("read of stack bytes that were never written")
        return bytes(memory[at:at + size])

    def _write(self, address, data):
        memory, at = self._region(address, len(data))
        if memory is self.context:
            raise Fault("write to the context")
        memory[at:at + len(data)] = data
        if memory is self.stack:
            self.written[at:at + len(data)] = b"\1" * len(data)

    def _helper(self, number, r):
        if number == 5:
            return KTIME
        if number == 8:
            return 0
        if number == 14:
            return PID_TGID
        if number not in (1, 2, 3):
            raise Fault("helper %d is not modelled" % number)
        if not MAPS <= r[1] < MAPS + len(self.names):
            raise Fault("helper %d without a map in r1" % number)
        name = self.names[r[1] - MAPS]
        kind, key_size, value_size, entries = self.facts[name]
        key, table = self._read(r[2], key_size), self.maps[name]
        array = kind in (ARRAY, PERCPU_ARRAY)
        if number == 1:
            return table.get(key, 0)
        if number == 3:
            if array:
                return -EINVAL & U64
            return 0 if table.pop(key, None) else -ENOENT & U64
        value, flags = self._read(r[3], value_size), r[4]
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
        self._insert(name, key, value)
        return 0

    def run(self, packet=b"", context=None):
        """Execute once and return the low 32 bits of r0."""
        self.packet = bytearray(packet)
        self.context = bytearray(
            struct.pack("<6I", PACKET, PACKET + len(packet), PACKET, 1, 0, 0)
            if context is None else context
        )
        # Unwritten stack is random so that a stray read cannot pass.
        self.stack = bytearray(random.randbytes(STACK_SIZE))
        self.written = bytearray(STACK_SIZE)
        r = [0xDEAD_BEEF_DEAD_BEEF] * 11
        r[1], r[10] = CONTEXT, STACK
        at, steps = 0, 0
        while True:
            steps += 1
            if steps > STEP_LIMIT:
                raise Fault("no exit after %d instructions" % STEP_LIMIT)
            op, registers, offset, immediate = self.code[at]
            dst, src, at = registers & 15, registers >> 4, at + 1
            family = op & 7
            if op == 0x95:
                self.steps += steps
                return r[0] & 0xFFFFFFFF
            if op == 0x85:
                if src:
                    raise Fault("subprogram calls are not modelled")
                result = self._helper(immediate, r)
                r[:6] = [result] + [0xDEAD_BEEF_DEAD_BEEF] * 5
            elif op == 0x18:
                if at - 1 in self.map_loads:
                    r[dst] = MAPS + self.names.index(self.map_loads[at - 1])
                else:
                    high = self.code[at][3] & 0xFFFFFFFF
                    r[dst] = high << 32 | immediate & 0xFFFFFFFF
                at += 1
            elif family in (4, 7):
                r[dst] = self._alu(op, r[dst], r[src], immediate)
            elif family in (5, 6):
                if self._taken(op, r[dst], r[src], immediate):
                    at += immediate if op == 0x06 else offset
            else:
                self._memory(op, r, dst, src, offset, immediate)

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
            r[dst] = int.from_bytes(self._read(r[src] + offset, size),
                                    "little")
            return
        value = r[src] if family == 3 else immediate
        self._write(
            r[dst] + offset,
            (value & (1 << 8 * size) - 1).to_bytes(size, "little"),
        )
