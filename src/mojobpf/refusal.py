# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Explain why the kernel verifier refused an object.

The verifier says why in one or two lines behind the last instruction that
it looked at. Its words stand first in every message. :data:`REASONS` adds
what they usually mean and what to change in a Mojo program. Words that are
not in the table are shown without an explanation.

This is text for people. Whether an object passes is decided elsewhere and
never depends on it.

Standard library only.
"""

from __future__ import annotations

import re
import struct
from typing import NamedTuple

from .control_flow import CALL, STT_FUNC, Program
from .elf_reader import ElfError, parse_elf


class Reason(NamedTuple):
    pattern: str  # searched in the words of the verifier
    meaning: str
    remedy: str


# The first row that matches is used. To add one, take the words from
# kernel/bpf/ of Linux 6.6 and 7.4 (they can differ) and add a log to
# tests/unit/test_refusal.py.
REASONS = (
    Reason(
        r"map_value_or_null",
        "a map lookup can find nothing, and the program uses the result "
        "without a check.",
        "check the result of this same lookup first: `if hit:` before "
        "`hit[]`. After bpf_map_lookup, return when `found.is_null()`.",
    ),
    Reason(
        r"_or_null\b|Possibly NULL pointer",
        "a helper can return nothing, for example when the ring buffer is "
        "full, and the program uses the result without a check.",
        "check the result before you use it. After bpf_ringbuf_reserve, "
        "return when `record.is_null()`.",
    ),
    # Before the rows for the packet, the map value and other memory: Linux 6.6
    # says it with their words, as an access of size 0.
    Reason(
        r"invalid zero-sized read|invalid access to .*\bsize=0\b",
        "a helper gets a length that can be 0, and it does not accept 0.",
        "keep the length above 0, for example `max(min(length, 64), 1)`, or "
        "return before the call when it is 0.",
    ),
    Reason(
        r"invalid access to packet|offset is outside of the packet",
        "the program reads or writes packet bytes, but did not check that "
        "the packet is that long.",
        "before the access, return when `packet_short(frame, N)`, where N "
        "counts all bytes up to the end of the access. For an address that "
        "you compute, use `addr_short`. Inside a loop, check in every round.",
    ),
    Reason(
        r"invalid access to map value",
        "the program reads or writes outside the value of a map.",
        "keep the index or offset inside the size of the map's value: "
        "compare it with a constant just before the access. Compare the same "
        "number that you use: after a conversion to a smaller type, such as "
        "UInt8(n), the kernel does not connect the check with the access.",
    ),
    Reason(
        r"invalid access to memory",
        "the program reads or writes outside the memory that it has, for "
        "example past the end of a ring buffer record.",
        "reserve more bytes, or keep the access inside: mem_size is the size "
        "of the memory, off is where the access starts.",
    ),
    Reason(
        r"unbounded min value|min value is negative",
        "an index, an offset or a length can be negative for the kernel. "
        "Often it is an Int that was only checked from above.",
        "keep the number unsigned (UInt32 or UInt64) until it is checked, "
        "and do not convert it to Int before. For an array `cells` of 16 "
        "elements: `if n < 16:` before `cells[n]`, or "
        "`cells[n & 15]`. For the length of a helper: "
        "`min(length, 64)`.",
    ),
    Reason(
        r"unbounded memory access|pointer be out of bounds",
        "the kernel knows no limit that is small enough for an index, an "
        "offset or a length, so the access could be outside the memory.",
        "use an unsigned value and compare it with a constant just before "
        "the access.",
    ),
    Reason(
        r"bitwise operator \S+ on pointer prohibited",
        "this is a fault of MojoBPF, not of your program, unless you use "
        "`&`, `|` or `^` on an address yourself: the compiled code changes "
        "an address in a way that the kernel does not allow.",
        "please report it with the program at "
        "https://github.com/mingulov/mojobpf/issues. Until it is corrected, "
        "mask the index, for example `n & 15`, or use an unsigned variable "
        "as the index.",
    ),
    Reason(
        r"back-edge from insn",
        "Linux 6.6 refuses a loop that runs on into its own start. "
        "Linux 6.12 and later accept it when the loader has the privilege.",
        "write the loop with `for` over a constant range, or use the object "
        "on Linux 6.12 or later only.",
    ),
    Reason(
        r"infinite loop detected",
        "the kernel cannot see that a loop ends.",
        "give the loop a fixed number of rounds, for example "
        "`for _ in range(64):`, and leave it early with `break`.",
    ),
    Reason(
        r"program is too large|jumps is too complex",
        "the kernel follows every path through the program and gave up. "
        "Often a loop has many rounds, or many branches inside.",
        "use fewer rounds and fewer branches inside loops.",
    ),
    Reason(
        r"Unreleased reference|would lead to reference leak",
        "the program can end while it still holds something that it must "
        "give back, usually a ring buffer record.",
        "call bpf_ringbuf_submit or bpf_ringbuf_discard on every path after "
        "the reserve, also before an early return.",
    ),
    Reason(
        r"variable-offset .*\bstack|(?:read from|write to|access to) stack "
        r"\S+ off=",
        "the program, or a helper that it calls, reads or writes outside a "
        "local array or variable.",
        "compare the index, or the length for the helper, with the length of "
        "the array just before the access.",
    ),
    Reason(
        r"invalid\b.*\bread from stack (?:\S+ )?(?:off \S+\+|var_off )",
        "the program, or a helper that it calls, reads local memory that "
        "was not written before.",
        "write every byte of a variable or record before you read it or "
        "pass it to a helper, also the padding between fields.",
    ),
    Reason(
        r"!read_ok",
        "the program uses a value that was never set on this path.",
        "set the variable on every path before you use it, and return a "
        "value on every path.",
    ),
    Reason(
        r"invalid mem access 'scalar'",
        "the program uses a plain number as an address.",
        "take the address from the packet or from a lookup again, just "
        "before the access.",
    ),
    Reason(
        r"combined stack size",
        "a function and the functions that it calls use more than 512 bytes "
        "of local memory together.",
        "use fewer or smaller local variables, or keep large data in a map.",
    ),
    Reason(
        r"from non-GPL compatible program",
        "the program uses something of the kernel, usually a helper, that "
        "only programs under a GPL-compatible license may use.",
        "use another helper or do without it. If you may license the program "
        "that way, choose a GPL-compatible kernel_license in mojobpf.toml.",
    ),
)

_BEGIN = re.compile(r"(?:prog '([^']+)': )?-- BEGIN PROG LOAD LOG --\n")
_END = "-- END PROG LOAD LOG --"
# Linux 7.4 puts a long explanation behind its words; statistics end the log.
_BEHIND_WORDS = re.compile(
    r"^(?:Verification failed|processed \d+ insns|verification time )", re.M
)
_ADVICE = re.compile(r"^Suggestion:\n((?:  .*\n)+)", re.M)
_INSTRUCTION = re.compile(r"(\d+): \([0-9a-f]{2}\) (.*)")
# The kernel often writes these words on the line of the jump.
_WORDS_BEHIND_JUMP = re.compile(
    r"^(\d+: \([0-9a-f]{2}\) .*\S) (?=infinite loop detected at insn \d+$)",
    re.M,
)
_SOURCE = re.compile(r"; (.*?)(?: @ (\S+:\d+))?$")
# Lines that end the words when they are read from the last one upwards.
_WALK = re.compile(r"\d+: |; |from \d+ to|mark_precise|\[\.\.\. ")
# The state of the registers, which can stand between the words.
_STATE = re.compile(r"\s*(?:(?:cur|old) state:|frame\d+:|R\d+\w*=)")
_NAMED_INSTRUCTION = re.compile(
    r"(?:back-edge from|detected at) insn (\d+)"
)
_TAKEN_AT = re.compile(r"alloc_insn=(\d+)")
LOAD_LONG = 0x18
_BAD_OBJECT = (ElfError, IndexError, StopIteration, struct.error)
_WORDS_LIMIT = 400
_LAST_LINES = 8


def _printable(line: str) -> str:
    line = line.replace("\t", " ")
    return "".join(char for char in line if char.isprintable()).rstrip()


def quoted_log(log: str) -> list[str]:
    """The lines of a log, marked so that none can pass for our own."""
    return [("  | " + _printable(line)).rstrip() for line in log.splitlines()]


def _function_at(image: bytes, program: str, at: int) -> str | None:
    """The function that holds an instruction of the loaded program.

    libbpf puts each called function behind the program, once, in the order
    in which it meets the calls, and follows the calls of a function before
    it goes on. A function whose address is taken is placed as well; then
    only the program itself is told. Raises one of :data:`_BAD_OBJECT` for an
    odd object.
    """
    elf = parse_elf(image, program)
    section = next(
        elf.sections[symbol.shndx].name for symbol in elf.symbols
        if symbol.name == program and symbol.type == STT_FUNC
    )
    code = Program(elf, section)
    starts = [start for start, _ in code.functions] + [len(code.code)]
    ends = {
        start: next((end for end in starts if end > start), start)
        for start in starts
    }
    entry = next(
        start for start, name in code.functions if name == program
    )
    if at < ends[entry] - entry:
        return code.function_at(entry)
    placed, walk, size = [entry], [iter(range(entry, ends[entry]))], 0
    while walk:
        here = next(walk[-1], None)
        if here is None:
            walk.pop()
            continue
        op, registers, _, immediate = code.code[here]
        if here in code.function_addresses or (
            op == LOAD_LONG and registers >> 4 == 4
        ):
            return None
        # Source register 1 marks a call to a function of the program.
        if op != CALL or registers >> 4 != 1:
            continue
        called = code.calls.get(here, here + 1 + immediate)
        if called in ends and called not in placed:
            placed.append(called)
            walk.append(iter(range(called, ends[called])))
    for start in placed:
        size += ends[start] - start
        if at < size:
            return code.function_at(start)
    return None


def _lines_of_the_check(text: str) -> list[str]:
    """The lines of the verifier up to and with its words."""
    text = _BEHIND_WORDS.split(text.partition(_END)[0])[0]
    text = _WORDS_BEHIND_JUMP.sub(r"\1\n", text)
    return [_printable(line) for line in text.splitlines()]


def read_refusal(log: str, image: bytes) -> dict:
    """Read the log of a refused load of the object ``image``.

    A field is None when the log does not tell it. ``program`` and
    ``function`` are the raw names; :func:`refusal_lines` makes them safe.
    """
    begin = _BEGIN.search(log)
    text = log[begin.end():].partition(_END)[0] if begin else ""
    advice = _ADVICE.search(text)
    lines = _lines_of_the_check(text)
    words: list[str] = []
    for line in reversed(lines):
        if _WALK.match(line):
            break
        if line.strip() and not _STATE.match(line):
            words.insert(0, line.strip())
    said = "; ".join(words)[:_WORDS_LIMIT] or None
    program = begin.group(1) if begin else None
    number = code = source = None
    for line in lines:
        instruction = _INSTRUCTION.match(line)
        comment = _SOURCE.match(line)
        if instruction:
            number = int(instruction.group(1))
            code = re.split(r"\s+; ", instruction.group(2))[0].rstrip()
        elif comment:
            source = ": ".join(filter(None, reversed(comment.groups())))
    named = _NAMED_INSTRUCTION.search(said or "")
    if named and int(named.group(1)) != number:
        number, code = int(named.group(1)), None
    function = None
    if program and number is not None:
        try:
            function = _function_at(image, program, number)
        except _BAD_OBJECT:
            pass
    taken = _TAKEN_AT.search(said or "")
    reason = next(
        (row for row in REASONS if re.search(row.pattern, said or "")), None
    )
    return {
        "words": said,
        "meaning": reason.meaning if reason else None,
        "remedy": reason.remedy if reason else None,
        "program": program,
        "function": function,
        "instruction": number,
        "instruction_text": code,
        "taken_at": int(taken.group(1)) if taken else None,
        "source": source,
        "kernel_advice": (
            _printable(" ".join(advice.group(1).split())) if advice else None
        ),
    }


def refusal_lines(refusal: dict, log: str = "") -> list[str]:
    """What to tell the user: the reason, the advice, then the place.

    ``log``, or its end, is quoted when the words are not known.
    """
    words = refusal["words"]
    program, function = (
        name and _printable(name)
        for name in (refusal["program"], refusal["function"])
    )
    if words is None:
        lines = [
            "The kernel refused the program, but its log gives no reason."
        ]
    else:
        lines = ["The kernel refused the program: %s" % words]
    if refusal["meaning"]:
        lines.append("  this usually means: %s" % refusal["meaning"])
        lines.append("  what to change: %s" % refusal["remedy"])
    elif words is not None:
        begin = _BEGIN.search(log)
        check = _lines_of_the_check(log[begin.end():] if begin else log)
        # The end of a long log can lie behind the check, in the explanation.
        if begin or any(_INSTRUCTION.match(line) for line in check):
            lines.append(
                "  MojoBPF has no explanation for these words. The last "
                "lines of the check:"
            )
            lines += quoted_log(
                "\n".join([line for line in check if line][-_LAST_LINES:])
            )
        else:
            lines.append(
                "  MojoBPF has no explanation for these words. See the log "
                "below."
            )
        if refusal["kernel_advice"]:
            lines.append(
                "  the kernel suggests: %s" % refusal["kernel_advice"]
            )
    where = "program %s" % program if program else None
    if where and function not in (None, program):
        where = "function %s of %s" % (function, where)
        joint = "in"
    else:
        joint = "of"
    if refusal["instruction"] is not None:
        where = " ".join(filter(None, (
            "instruction %d" % refusal["instruction"],
            where and "%s %s" % (joint, where),
        )))
        if refusal["instruction_text"]:
            where += ": %s" % refusal["instruction_text"]
    if where:
        lines.append("  where: %s" % where)
    if refusal["taken_at"] is not None:
        lines.append("  taken at: instruction %d" % refusal["taken_at"])
    if refusal["source"]:
        lines.append("  source: %s" % refusal["source"])
    return lines
