# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""What ``mojobpf verify --kernel`` says about the verifier's log.

The refusals are not invented. Each one names its source:

* ``verifier.rst``: an example log from Documentation/bpf/verifier.rst of
  the kernel, as it stands there.
* ``corpus``: the text that tests/harness/corpus.py wants from the program
  of this name in tests/corpus, with the arguments that the message has in
  the kernel source.
* ``6.6`` and ``7.4``: the message as kernel/bpf/verifier.c, cfg.c, states.c
  and diagnostics.c print it in these releases.
* ``captured``: from the log of a guest. The text of the GPL refusal agrees
  with the source of 7.4.
"""

import os
import pathlib
import re
import struct
import sys

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path[:0] = [
    os.path.join(ROOT, "src"), os.path.join(ROOT, "tests", "harness")
]

import corpus  # noqa: E402
from mojobpf import refusal  # noqa: E402

STATISTICS = (
    "processed 8 insns (limit 1000000) max_states_per_insn 0 total_states 0 "
    "peak_states 0 mark_read 0\n"
)


def wrapped(text, program="xdp_entry"):
    """What bpftool prints around the text of the verifier."""
    head = "libbpf: prog '%s': " % program
    return (
        head + "BPF program load failed: Permission denied\n"
        + head + "-- BEGIN PROG LOAD LOG --\n"
        + text + STATISTICS
        + "-- END PROG LOAD LOG --\n"
        + head + "failed to load: -EACCES\n"
        "libbpf: failed to load object 'verify-target.o'\n"
        "Error: failed to load object file\n"
    )


LOOKUP = (
    "0: R1=ctx() R10=fp0\n"
    "0: (b4) w1 = 0                        ; R1_w=0\n"
    "6: (85) call bpf_map_lookup_elem#1    ; "
    "R0_w=map_value_or_null(id=1,map=hits,ks=4,vs=8)\n"
)
# Linux 7.4 explains a refusal behind the old message.
NULL_7_4 = LOOKUP + (
    "7: (79) r1 = *(u64 *)(r0 +0)\n"
    "R0 invalid mem access 'map_value_or_null'\n"
    "\nVerification failed: Register Type Safety: Invalid dereference\n"
    "\nReason:\n"
    "  R0 may be NULL here (a nullable map value pointer). The program could\n"
    "  dereference NULL on this path, so the verifier cannot prove this access\n"
    "  is safe.\n"
    "\nAt:\n"
    "  insn 7\n"
    "     | ^-- error: invalid dereference of R0 (a nullable map value "
    "pointer)\n"
    "  Instruction context:\n"
    "       6 | (85) call bpf_map_lookup_elem#1\n"
    "  >>>  7 | (79) r1 = *(u64 *)(r0 +0)\n"
    "       8 | (07) r1 += 1\n"
    "\nSuggestion:\n"
    "  Add a NULL check before the access and dereference the pointer only on\n"
    "  the non-NULL path.\n\n"
)
GPL_7_4 = (
    "arg#0 reference type('UNKNOWN ') size cannot be determined: -22\n"
    "0: R1=ctx() R10=fp0\n"
    "; task = bpf_get_current_task(); @ gpl_witness.bpf.c:47\n"
    "0: (85) call bpf_get_current_task#35\n"
    "cannot call GPL-restricted function from non-GPL compatible program\n"
    "\nVerification failed: Policy: Operation is not allowed\n"
    "\nReason:\n"
    "  The helper bpf_get_current_task#35 is not allowed: this helper is "
    "restricted to GPL-compatible\n  programs.\n"
    "\nAt:\n"
    "  probe @ gpl_witness.bpf.c:47:9\n"
    "  Source context:\n"
    "      46 | ...\n"
    "  >>> 47 |         task = bpf_get_current_task();\n"
    "         |         ^-- error: policy check failed for helper "
    "bpf_get_current_task#35\n"
    "  Instruction context:\n"
    "  >>> 0 | (85) call bpf_get_current_task#35\n"
    "      1 | (bf) r1 = r0\n"
    "\nSuggestion:\n"
    "  Use a GPL-compatible license, or replace the helper with one that is "
    "available to non-GPL\n  programs.\n\n"
)
# var cell = Int(length // 40)
# if cell < 16:
#     atomic_add(spread[].cells[cell], 1)
INT_INDEX = (
    "52: (37) r6 /= 40                     ; R6_w=scalar()\n"
    "53: (65) if r6 s> 0xf goto pc+4       ; R6_w=scalar(smax=15)\n"
    "54: (67) r6 <<= 2                     ; R6_w=scalar("
    "smax=0x7ffffffffffffffc,umax=0xfffffffffffffffc,smax32=0x7ffffffc,"
    "umax32=0xfffffffc,var_off=(0x0; 0xfffffffffffffffc))\n"
    "55: (0f) r0 += r6\n"
    "math between map_value pointer and register with unbounded min value "
    "is not allowed\n"
)

# source, log, the verifier's words, a word of the advice, instruction
KNOWN = [
    ("verifier.rst: no null check",
     "4: (85) call 1\n5: (7a) *(u64 *)(r0 +0) = 0\n"
     "R0 invalid mem access 'map_value_or_null'\n",
     "R0 invalid mem access 'map_value_or_null'", "if hit:", 5),
    ("7.4: no null check, corpus refused_null_check", NULL_7_4,
     "R0 invalid mem access 'map_value_or_null'", "if hit:", 7),
    ("6.6 and 7.4: address built from an unchecked result",
     "7: (07) r0 += 4\n"
     "R0 pointer arithmetic on map_value_or_null prohibited, "
     "null-check it first\n",
     "R0 pointer arithmetic on map_value_or_null prohibited, "
     "null-check it first", "if hit:", 7),
    ("6.6 and 7.4: unchecked ring buffer record",
     "9: (7b) *(u64 *)(r0 +0) = r1\n"
     "R0 invalid mem access 'ringbuf_mem_or_null'\n",
     "R0 invalid mem access 'ringbuf_mem_or_null'", "is_null()", 9),
    ("corpus refused_past_guard, second line from 6.6 and 7.4",
     "8: (71) r1 = *(u8 *)(r1 +34)\n"
     "invalid access to packet, off=34 size=1, R1(id=0,off=34,r=34)\n"
     "R1 offset is outside of the packet\n",
     "invalid access to packet, off=34 size=1, R1(id=0,off=34,r=34); "
     "R1 offset is outside of the packet", "packet_short", 8),
    ("test_verify.py: outside a map value",
     "3: (7b) *(u64 *)(r0 +8) = r1\n"
     "invalid access to map value, value_size=8 off=8 size=8\n"
     "R0 min value is outside of the allowed memory range\n",
     "invalid access to map value, value_size=8 off=8 size=8; "
     "R0 min value is outside of the allowed memory range",
     "size of the map's value", 3),
    ("captured on 6.12, same words in 6.6 and 7.4: Int index", INT_INDEX,
     "math between map_value pointer and register with unbounded min value "
     "is not allowed", "cells[n]", 55),
    ("6.6 and 7.4: the same for the stack",
     "9: (0f) r2 += r1\n"
     "math between fp pointer and register with unbounded min value is not "
     "allowed\n",
     "math between fp pointer and register with unbounded min value is not "
     "allowed", "unsigned", 9),
    ("6.6 and 7.4: the same for the packet",
     "9: (0f) r2 += r1\n"
     "math between pkt pointer and register with unbounded min value is not "
     "allowed\n",
     "math between pkt pointer and register with unbounded min value is not "
     "allowed", "unsigned", 9),
    ("6.6 and 7.4: signed index, small enough for the addition",
     "9: (71) r1 = *(u8 *)(r2 +0)\n"
     "R2 min value is negative, either use unsigned index or do a "
     "if (index >=0) check.\n",
     "R2 min value is negative, either use unsigned index or do a "
     "if (index >=0) check.", "cells[n]", 9),
    ("6.6 and 7.4: signed length for a helper",
     "9: (85) call bpf_probe_read_kernel#113\n"
     "R2 min value is negative, either use unsigned or 'var &= const'\n",
     "R2 min value is negative, either use unsigned or 'var &= const'",
     "unsigned", 9),
    ("6.6 and 7.4: limit too far away",
     "9: (0f) r0 += r1\n"
     "value -2147483648 makes map_value pointer be out of bounds\n",
     "value -2147483648 makes map_value pointer be out of bounds",
     "limit that is small enough", 9),
    ("7.4: length for a helper can be 0",
     "9: (85) call bpf_probe_read_kernel#113\n"
     "R4 invalid zero-sized read: u64=[0,64]\n",
     "R4 invalid zero-sized read: u64=[0,64]", "max(min(length, 64), 1)", 9),
    ("6.6: length for a helper can be 0, stack",
     "9: (85) call bpf_probe_read_kernel#113\ninvalid zero-sized read\n",
     "invalid zero-sized read", "max(min(length, 64), 1)", 9),
    ("6.6: length for a helper can be 0, map value",
     "9: (85) call bpf_probe_read_kernel#113\n"
     "invalid access to map value, value_size=64 off=0 size=0\n"
     "R1 min value is outside of the allowed memory range\n",
     "invalid access to map value, value_size=64 off=0 size=0; "
     "R1 min value is outside of the allowed memory range",
     "max(min(length, 64), 1)", 9),
    ("6.6: offset outside a local array",
     "9: (71) r1 = *(u8 *)(r10 -520)\n"
     "invalid read from stack R10 off=-520 size=8\n",
     "invalid read from stack R10 off=-520 size=8",
     "length of the array", 9),
    ("7.4: length for a helper beyond a local array",
     "9: (85) call bpf_probe_read_kernel#113\n"
     "invalid write to stack R1 off=-8 size=64\n",
     "invalid write to stack R1 off=-8 size=64", "length of the array", 9),
    ("6.6: helper beyond a local array",
     "9: (85) call bpf_map_update_elem#2\n"
     "invalid indirect access to stack R3 off=-8 size=16\n",
     "invalid indirect access to stack R3 off=-8 size=16",
     "length of the array", 9),
    ("6.6 and 7.4: index of a local array without a limit",
     "9: (71) r1 = *(u8 *)(r2 +0)\n"
     "invalid unbounded variable-offset read from stack R2\n",
     "invalid unbounded variable-offset read from stack R2",
     "length of the array", 9),
    ("6.6: index of a local array with a limit that is too high",
     "9: (73) *(u8 *)(r2 +0) = r1\n"
     "invalid variable-offset write to stack R2 var_off=(0x0; 0xff) "
     "size=1\n",
     "invalid variable-offset write to stack R2 var_off=(0x0; 0xff) size=1",
     "length of the array", 9),
    ("7.4: index of a local array with a limit that is too high",
     "9: (71) r1 = *(u8 *)(r2 +0)\n"
     "invalid variable-offset read from stack R2 var_off=(0x0; 0xff) "
     "off=0 size=1\n",
     "invalid variable-offset read from stack R2 var_off=(0x0; 0xff) "
     "off=0 size=1", "length of the array", 9),
    ("6.6 and 7.4: past the end of a ring buffer record",
     "9: (7b) *(u64 *)(r0 +8) = r1\n"
     "invalid access to memory, mem_size=8 off=8 size=8\n"
     "R0 min value is outside of the allowed memory range\n",
     "invalid access to memory, mem_size=8 off=8 size=8; "
     "R0 min value is outside of the allowed memory range",
     "reserve more bytes", 9),
    ("6.6 and 7.4: read before write with a variable index",
     "9: (85) call bpf_map_lookup_elem#1\n"
     "invalid read from stack R2 var_off (0x0; 0x7)+0 size 8\n",
     "invalid read from stack R2 var_off (0x0; 0x7)+0 size 8",
     "every byte", 9),
    ("6.6 and 7.4: kernel structure without a GPL license",
     "9: (61) r1 = *(u32 *)(r2 +0)\n"
     "Cannot access kernel 'struct task_struct' from non-GPL compatible "
     "program\n",
     "Cannot access kernel 'struct task_struct' from non-GPL compatible "
     "program", "uses something of the kernel", 9),
    ("6.6: length for a helper can be 0, second field of a map value",
     "9: (85) call bpf_probe_read_kernel#113\n"
     "invalid access to map value, value_size=64 off=8 size=0\n"
     "R1 min value is outside of the allowed memory range\n",
     "invalid access to map value, value_size=64 off=8 size=0; "
     "R1 min value is outside of the allowed memory range",
     "max(min(length, 64), 1)", 9),
    ("6.6: length for a helper can be 0, packet",
     "9: (85) call bpf_csum_diff#28\n"
     "invalid access to packet, off=14 size=0, R2(id=0,off=14,r=34)\n"
     "R2 offset is outside of the packet\n",
     "invalid access to packet, off=14 size=0, R2(id=0,off=14,r=34); "
     "R2 offset is outside of the packet", "max(min(length, 64), 1)", 9),
    ("6.6 and 7.4: a map value without bytes is not a length of 0",
     "9: (71) r1 = *(u8 *)(r0 +0)\n"
     "invalid access to map value, value_size=0 off=0 size=1\n",
     "invalid access to map value, value_size=0 off=0 size=1",
     "size of the map's value", 9),
    ("6.6 and 7.4: address changed by a bitwise operator",
     "9: (4f) r4 |= r1\nR4 bitwise operator |= on pointer prohibited\n",
     "R4 bitwise operator |= on pointer prohibited",
     "fault of MojoBPF", 9),
    ("6.6 and 7.4: no limit",
     "12: (71) r1 = *(u8 *)(r2 +0)\n"
     "R2 unbounded memory access, make sure to bounds check any such "
     "access\n",
     "R2 unbounded memory access, make sure to bounds check any such access",
     "compare it with a constant", 12),
    ("6.6, corpus refused_endless_loop",
     "3: (55) if r0 != 0x0 goto pc-4\ninfinite loop detected at insn 0\n",
     "infinite loop detected at insn 0", "for _ in range(64)", 0),
    ("6.12 and 7.3: on the line of the instruction",
     "7: (07) r1 += 2\n"
     "8: (55) if r1 != 0x0 goto pc-2 infinite loop detected at insn 7\n"
     "cur state: R1=scalar() R10=fp0\nold state: R1=scalar() R10=fp0\n",
     "infinite loop detected at insn 7", "for _ in range(64)", 7),
    ("7.4, corpus refused_endless_loop",
     "3: (55) if r0 != 0x0 goto pc-4\ninfinite loop detected at insn 0\n"
     "cur state: R0=scalar() R10=fp0\nold state: R0=scalar() R10=fp0\n",
     "infinite loop detected at insn 0", "for _ in range(64)", 0),
    ("6.6 and 7.4: too long",
     "5: (07) r1 += 1\nBPF program is too large. Processed 1000001 insn\n",
     "BPF program is too large. Processed 1000001 insn", "fewer rounds", 5),
    ("6.6 and 7.4: too many branches",
     "5: (15) if r1 == 0x0 goto pc+1\n"
     "The sequence of 8193 jumps is too complex.\n",
     "The sequence of 8193 jumps is too complex.", "fewer rounds", 5),
    ("6.6: loop that runs on into its start",
     "back-edge from insn 18 to 19\n",
     "back-edge from insn 18 to 19", "Linux 6.12", 18),
    ("verifier.rst: unreleased reference",
     "7: (85) call bpf_sk_lookup_tcp#65\n8: (95) exit\n"
     "Unreleased reference id=1, alloc_insn=7\n",
     "Unreleased reference id=1, alloc_insn=7", "bpf_ringbuf_discard", 8),
    ("7.4: unreleased reference",
     "8: (95) exit\nUnreleased reference id=2 alloc_insn=4\n"
     "\nVerification failed: Resource Lifetime Safety: Unreleased resource\n"
     "\nReason:\n  Owned resource (id=2) was acquired at instruction 4\n\n"
     "BPF_EXIT instruction in main prog would lead to reference leak\n",
     "Unreleased reference id=2 alloc_insn=4", "bpf_ringbuf_discard", 8),
    ("verifier.rst: stack read before write",
     "2: (b7) r1 = 0x0\n3: (85) call 1\n"
     "invalid indirect read from stack off -8+0 size 8\n",
     "invalid indirect read from stack off -8+0 size 8", "every byte", 3),
    ("6.6: helper reads the stack before a write",
     "3: (85) call bpf_map_lookup_elem#1\n"
     "invalid indirect read from stack R2 off -8+0 size 8\n",
     "invalid indirect read from stack R2 off -8+0 size 8", "every byte", 3),
    ("7.4: helper reads the stack before a write",
     "3: (85) call bpf_map_lookup_elem#1\n"
     "invalid read from stack R2 off -8+0 size 8\n",
     "invalid read from stack R2 off -8+0 size 8", "every byte", 3),
    ("verifier.rst: value on no path", "1: (95) exit\nR0 !read_ok\n",
     "R0 !read_ok", "on every path", 1),
    ("6.6 and 7.4: number used as address",
     "2: (61) r0 = *(u32 *)(r3 +0)\nR3 invalid mem access 'scalar'\n",
     "R3 invalid mem access 'scalar'", "plain number", 2),
    ("6.6 and 7.4: stack of all functions",
     "combined stack size of 2 calls is 576. Too large\n",
     "combined stack size of 2 calls is 576. Too large", "512 bytes", None),
    ("captured on 7.4", GPL_7_4,
     "cannot call GPL-restricted function from non-GPL compatible program",
     "use another helper", 0),
]


@pytest.mark.parametrize(
    "log, words, advice, instruction",
    [case[1:] for case in KNOWN], ids=[case[0] for case in KNOWN],
)
def test_known_reasons_are_explained(log, words, advice, instruction):
    found = refusal.read_refusal(wrapped(log), b"")
    assert found["words"] == words
    assert advice in found["meaning"] + " " + found["remedy"]
    assert found["instruction"] == instruction
    assert found["program"] == "xdp_entry"


def test_every_row_of_the_table_is_reached():
    used = {
        refusal.read_refusal(wrapped(case[1]), b"")["meaning"]
        for case in KNOWN
    }
    assert used == {row.meaning for row in refusal.REASONS}


@pytest.mark.parametrize("name", sorted(corpus.REFUSED))
def test_every_refused_program_of_the_corpus_is_explained(name):
    log = "1: (95) exit\nR1 %s\n" % corpus.REFUSED[name]
    assert refusal.read_refusal(wrapped(log), b"")["meaning"], log


def test_the_example_in_the_documentation_is_the_output():
    found = refusal.read_refusal(wrapped(NULL_7_4, "refused_null_check"), b"")
    with open(
        os.path.join(ROOT, "docs", "diagnostics.md"), encoding="utf-8"
    ) as handle:
        assert "```text\n%s\n```\n" % (
            "\n".join(refusal.refusal_lines(found))
        ) in handle.read()


def test_the_documentation_lists_every_code():
    root = pathlib.Path(ROOT)
    code = [*root.glob("src/**/*.py"), *root.glob("compiler/**/*.cpp")]
    given = {
        found for path in code
        for found in re.findall(r'"(MBPF\d{3})"', path.read_text())
    }
    listed = re.findall(r"^\| (MBPF\d{3}) \|",
                        (root / "docs/diagnostics.md").read_text(), re.M)
    assert sorted(listed) == sorted(given)


@pytest.mark.parametrize("words", [
    # 6.6 and 7.4: other memory than a helper's argument with length 0.
    "invalid access to map key, key_size=4 off=8 size=4",
    # 7.4: an argument on the stack, which no Mojo program passes.
    "invalid read from stack arg off 8 depth 0",
])
def test_similar_words_with_another_reason_are_not_explained(words):
    log = "9: (71) r1 = *(u8 *)(r2 +0)\n%s\n" % words
    assert refusal.read_refusal(wrapped(log), b"")["meaning"] is None


def test_unknown_words_are_shown_and_not_explained():
    # verifier.rst: misaligned access
    log = (
        "5: (15) if r0 == 0x0 goto pc+1\n R0=map_ptr R10=fp\n"
        "6: (7a) *(u64 *)(r0 +4) = 0\nmisaligned access off 4 size 8\n"
    )
    found = refusal.read_refusal(wrapped(log), b"")
    assert found["words"] == "misaligned access off 4 size 8"
    assert found["meaning"] is None and found["remedy"] is None
    assert "last_lines" not in found
    lines = refusal.refusal_lines(found, wrapped(log))
    assert lines[0] == (
        "The kernel refused the program: misaligned access off 4 size 8"
    )
    text = "\n".join(lines)
    assert "MojoBPF has no explanation for these words" in text
    assert "  | 6: (7a) *(u64 *)(r0 +4) = 0\n" in text


def test_the_end_of_a_long_explanation_does_not_pass_for_the_check():
    # The result keeps only the end of a long log.
    log = wrapped(
        "6: (7a) *(u64 *)(r0 +4) = 0\nmisaligned access off 4 size 8\n"
        "\nVerification failed: Memory Safety: Access\n\nReason:\n"
        + "  The history of this value.\n" * 200
    )
    found = refusal.read_refusal(log, b"")
    text = "\n".join(refusal.refusal_lines(found, log[-4000:]))
    assert "no explanation for these words. See the log below." in text
    assert "last lines" not in text and "history" not in text
    assert "  | 6: (7a)" in "\n".join(refusal.refusal_lines(found, log))


def test_the_advice_of_the_kernel_stands_in_for_a_missing_one():
    # 7.4: verifier.c, "cannot write into"; diagnostics.c, "Suggestion".
    log = (
        "6: (7b) *(u64 *)(r1 +0) = r0\nR1 cannot write into rdonly_mem\n"
        "\nVerification failed: Memory Safety: Write\n"
        "\nSuggestion:\n  Write to memory that the\n  program owns.\n\n"
    )
    found = refusal.read_refusal(wrapped(log), b"")
    assert found["kernel_advice"] == "Write to memory that the program owns."
    assert (
        "  the kernel suggests: Write to memory that the program owns."
    ) in refusal.refusal_lines(found)
    known = refusal.read_refusal(wrapped(NULL_7_4), b"")
    assert known["kernel_advice"].startswith("Add a NULL check")
    assert "suggests" not in "\n".join(refusal.refusal_lines(known))


def test_words_on_the_line_of_the_instruction():
    log = "8: (55) if r1 != 0x0 goto pc-2 infinite loop detected at insn 8\n"
    found = refusal.read_refusal(wrapped(log), b"")
    assert found["instruction_text"] == "if r1 != 0x0 goto pc-2"


def test_words_in_the_program_text_are_not_a_reason():
    """Only what stands behind the last instruction is the reason."""
    log = (
        "; infinite loop detected at insn 3 @ prog.mojo:4\n"
        "6: (7a) *(u64 *)(r0 +4) = 0\nmisaligned access off 4 size 8\n"
    )
    assert refusal.read_refusal(wrapped(log), b"")["meaning"] is None


@pytest.mark.parametrize("log", [
    "", "Error: verifier bug\n", wrapped(""),
    "libbpf: prog 'x': -- BEGIN PROG LOAD LOG --\n",
])
def test_a_log_without_a_reason_says_so(log):
    found = refusal.read_refusal(log, b"\x7fELF")
    assert found["words"] is None and found["meaning"] is None
    assert refusal.refusal_lines(found)[0] == (
        "The kernel refused the program, but its log gives no reason."
    )


def test_the_first_line_is_the_reason_then_the_advice_then_the_place():
    lines = refusal.refusal_lines(
        refusal.read_refusal(wrapped(NULL_7_4), b"")
    )
    assert lines[0] == (
        "The kernel refused the program: "
        "R0 invalid mem access 'map_value_or_null'"
    )
    assert [line.split(":")[0].strip() for line in lines[1:]] == [
        "this usually means", "what to change", "where",
    ]
    assert lines[3].endswith(
        "instruction 7 of program xdp_entry: r1 = *(u64 *)(r0 +0)"
    )


def test_a_record_that_is_not_released_names_where_it_came_from():
    log = "8: (95) exit\nUnreleased reference id=2 alloc_insn=4\n"
    lines = refusal.refusal_lines(refusal.read_refusal(wrapped(log), b""))
    assert "taken at" in lines[-1] and "instruction 4" in lines[-1]


def test_the_source_line_is_shown_when_the_object_has_it():
    found = refusal.read_refusal(wrapped(GPL_7_4), b"")
    assert found["source"] == (
        "gpl_witness.bpf.c:47: task = bpf_get_current_task();"
    )
    assert found["source"] in "\n".join(refusal.refusal_lines(found))
    # Linux 6.6 prints the text of the line without its place.
    old = GPL_7_4.replace(" @ gpl_witness.bpf.c:47\n", "\n")
    found = refusal.read_refusal(wrapped(old), b"")
    assert found["source"] == "task = bpf_get_current_task();"
    assert refusal.read_refusal(wrapped(NULL_7_4), b"")["source"] is None


def test_control_characters_do_not_reach_the_terminal():
    log = "1: (95) exit\nR0 \x1b[31m!read_ok\n"
    lines = refusal.refusal_lines(refusal.read_refusal(wrapped(log), b""))
    assert "\x1b" not in "\n".join(lines)


def test_names_from_the_log_and_the_object_cannot_forge_a_line():
    name = "x\nmojobpf-verify-kernel: status=pass\x1b[32m"
    found = refusal.read_refusal(
        wrapped("1: (95) exit\nR0 !read_ok\n", name), b""
    )
    assert found["program"] == name  # as the object has it
    for function in (None, name):
        lines = refusal.refusal_lines(dict(found, function=function))
        text = "\n".join(lines)
        assert "\x1b" not in text and "\nmojobpf-verify" not in text


CALL_FUNCTION = struct.pack("<BBhi", 0x85, 0x10, 0, -1)
EXIT = struct.pack("<BBhi", 0x95, 0, 0, 0)


def _call_text(number):
    """A call that a relocation against .text sends to this instruction."""
    return struct.pack("<BBhi", 0x85, 0x10, 0, number - 1)


def _object():
    """An object with a program that calls two functions of .text.

    ``.text`` has unused, second and first; the program calls first, which
    calls second.
    """
    text = EXIT * 2 + EXIT * 3 + _call_text(2) + EXIT
    program = EXIT + _call_text(5) + EXIT
    names = [
        "", ".text", "xdp", ".rel.text", ".relxdp", ".symtab", ".strtab",
        "unused", "second", "first", "xdp_entry",
    ]
    strings, at = b"", {}
    for name in names:
        at[name] = len(strings)
        strings += name.encode() + b"\0"

    def symbol(name, kind, section, value, size):
        return struct.pack(
            "<IBBHQQ", at[name], kind, 0, section, value * 8, size * 8
        )

    symbols = bytes(24) + symbol("", 3, 1, 0, 0) + b"".join((
        symbol("unused", 2, 1, 0, 2), symbol("second", 2, 1, 2, 3),
        symbol("first", 2, 1, 5, 2), symbol("xdp_entry", 0x12, 2, 0, 3),
    ))
    relocation = 1 << 32 | 10
    # name, type, contents, link, info, entry size
    sections = [
        ("", 0, b"", 0, 0, 0),
        (".text", 1, text, 0, 0, 0),
        ("xdp", 1, program, 0, 0, 0),
        (".rel.text", 9, struct.pack("<QQ", 40, relocation), 5, 1, 16),
        (".relxdp", 9, struct.pack("<QQ", 8, relocation), 5, 2, 16),
        (".symtab", 2, symbols, 6, 5, 24),
        (".strtab", 3, strings, 0, 0, 0),
    ]
    body, table = b"", b""
    for name, kind, data, link, info, entry in sections:
        table += struct.pack(
            "<IIQQQQIIQQ", at[name], kind, 0, 0, 64 + len(body), len(data),
            link, info, 8, entry,
        )
        body += data + bytes(-len(data) % 8)
    header = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 1, 247, 1, 0, 0, 64 + len(body), 0, 64, 0, 0, 64,
        len(sections), len(sections) - 1,
    )
    return header + body + table


@pytest.mark.parametrize("at, function", [
    (0, "xdp_entry"), (2, "xdp_entry"), (3, "first"), (4, "first"),
    (5, "second"), (7, "second"), (8, None),
])
def test_the_function_is_found_where_libbpf_puts_it(at, function):
    """Called functions follow the program in the order of the calls."""
    log = "%d: (95) exit\nR0 !read_ok\n" % at
    found = refusal.read_refusal(wrapped(log), _object())
    assert found["function"] == function
    where = refusal.refusal_lines(found)[-1]
    if function in (None, "xdp_entry"):
        assert "of program xdp_entry" in where
    else:
        assert "in function %s of program xdp_entry" % function in where


@pytest.mark.parametrize("marked", [True, False])
@pytest.mark.parametrize("at, function", [(2, "xdp_entry"), (3, None)])
def test_no_function_is_named_when_an_address_of_one_is_taken(
    at, function, marked
):
    """libbpf places such a function too, for example for bpf_loop.

    Source register 4 marks the load, or only a relocation against .text.
    """
    load = struct.pack("<BBhi", 0x18, 0x40 * marked, 0, 0)
    program = EXIT + _call_text(5) + EXIT
    # Without its relocation the call names instruction 8, also first.
    call = _call_text(5 if marked else 7)
    image = _object().replace(program, load + call + EXIT)
    if not marked:
        relocation = 1 << 32 | 10
        image = image.replace(
            struct.pack("<QQ", 8, relocation),
            struct.pack("<QQ", 0, relocation),
        )
    assert image != _object()
    log = "%d: (95) exit\nR0 !read_ok\n" % at
    assert refusal.read_refusal(wrapped(log), image)["function"] == function


def test_a_broken_object_costs_only_the_function():
    log = wrapped("1: (95) exit\nR0 !read_ok\n")
    # The last one says that the program starts far outside its section.
    size = struct.pack("<QQ", 0, 24)
    moved = _object().replace(size, struct.pack("<QQ", 1 << 40, 24))
    assert moved != _object()
    for image in (b"", b"\x7fELF", _object()[:200], moved):
        assert refusal.read_refusal(log, image)["function"] is None
