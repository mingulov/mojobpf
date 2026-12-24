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

``Machine.run_together`` executes several packets at once, as several
CPUs would, switching between them at random instructions.
"""

import struct
from pathlib import Path

from mojobpf.control_flow import read_program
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


class Execution:
    """The memory of one run: packet, context and a stack per function."""

    def __init__(self, packet, context):
        self.packet = bytearray(packet)
        self.context = bytearray(
            struct.pack("<6I", PACKET, PACKET + len(packet), PACKET, 1, 0, 0)
            if context is None else context
        )
        self.frames = []


class Machine:
    """One loaded object: its code, its maps and their contents."""

    def __init__(self, path, section="xdp", forget_operands=False):
        """With ``forget_operands``, the stack bytes that a map operation
        took as key or value count as never written after it. The copies for
        two operations may have the same place on the stack, so this finds a
        copy that keeps bytes of the one before."""
        self.forget_operands = forget_operands
        program = read_program(Path(path).read_bytes(), str(path), section)
        self.code, self.calls = program.code, program.calls
        self.map_loads = program.map_loads
        self.refused_back_edge = program.refused_back_edge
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
            (PACKET, self.now.packet),
            (CONTEXT, self.now.context),
            *((base, memory) for base, memory, _ in self.now.frames),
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
        for _, stack, written in self.now.frames:
            if memory is stack and not all(written[at:at + size]):
                raise Fault("read of stack bytes that were never written")
        return bytes(memory[at:at + size])

    def _write(self, address, data):
        memory, at = self._region(address, len(data))
        if memory is self.now.context:
            raise Fault("write to the context")
        memory[at:at + len(data)] = data
        for _, stack, written in self.now.frames:
            if memory is stack:
                written[at:at + len(data)] = b"\1" * len(data)

    def _enter(self):
        """Give the function that starts now its stack; return its end."""
        frames = self.now.frames
        if len(frames) == FRAMES:
            raise Fault("more than %d nested calls" % FRAMES)
        end = STACK + 2 * STACK_SIZE * len(frames)
        frames.append((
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
        result = self._map_operation(number, r)
        if self.forget_operands:
            _, key_size, value_size, _ = self.facts[self.names[r[1] - MAPS]]
            self._forget(r[2], key_size)
            if number == 2:
                self._forget(r[3], value_size)
        return result

    def _forget(self, address, size):
        memory, at = self._region(address, size)
        for _, stack, written in self.now.frames:
            if memory is stack:
                written[at:at + size] = bytes(size)

    def _map_operation(self, number, r):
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
        self.now = Execution(packet, context)
        execution = self._execute()
        while True:
            try:
                next(execution)
            except StopIteration as done:
                return done.value

    def run_together(self, packets, rng):
        """Execute once per packet, all at the same time.

        ``rng`` picks which execution takes the next instruction. The
        return values come back in the order of the packets.
        """
        executions = [Execution(packet, None) for packet in packets]
        running = {i: self._execute() for i in range(len(packets))}
        results = [None] * len(packets)
        while running:
            index = rng.choice(sorted(running))
            self.now = executions[index]
            try:
                next(running[index])
            except StopIteration as done:
                results[index] = done.value
                del running[index]
        return results

    def _execute(self):
        """Run in ``self.now``, pausing before each instruction."""
        callers = []
        r = [None] * 11
        r[1], r[10] = CONTEXT, self._enter()
        at, steps = 0, 0
        while True:
            yield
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
                    self.now.frames.pop()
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
        if family == 3 and mode == 6 and size >= 4 and immediate in (0, 1):
            # An atomic add; with 1 the register receives the old value.
            address, amount = self._set(r, dst) + offset, self._set(r, src)
            memory, _ = self._region(address, size)
            if address % size or memory is self.now.packet:
                raise Fault("atomic access to %#x" % address)
            old = int.from_bytes(self._read(address, size), "little")
            total = old + amount & (1 << 8 * size) - 1
            self._write(address, total.to_bytes(size, "little"))
            if immediate:
                r[src] = old
            return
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
