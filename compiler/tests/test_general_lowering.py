# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""The general lowering's rules, one by one, from LLVM IR.

``tests/compile/test_general_programs.py`` covers what programs written
in Mojo do and how they are refused. These tests cover the rules the
frontend rarely or never triggers, and the flow of kernel addresses.
They check verdicts and, for accepted input, that the output verifies
and has a BPF object; they do not pin instruction sequences.
"""

import json
import os
from pathlib import Path
import random
import re
import struct
import sys

import pytest

from lowering_tools import (ATTRS, LAYOUT, checked, digest, llvm_tool,
                            lower_tool, run)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests" / "harness"))
sys.path.insert(0, str(ROOT / "tests" / "core"))
from bpf_interp import (  # noqa: E402
    Fault, KTIME, Machine, Pointer, arithmetic,
)
from btfext_reader import read_relocations  # noqa: E402
from mojobpf.build import KEEP_BLOCK_ORDER  # noqa: E402
from mojobpf.capabilities import SUPPORTED_PROFILES  # noqa: E402
from mojobpf.inspect import object_map_specs  # noqa: E402

MAP = "__mojobpf_map_%s_v2.m.hash.8.8.4"
LOOKUP, UPDATE, DELETE = (
    MAP % operation for operation in ("lookup", "update", "delete")
)
DECLARATIONS = f"""
declare i64 @{LOOKUP}(i64)
declare i64 @{UPDATE}(i64, i64, i64)
declare i64 @{DELETE}(i64)
declare i64 @__mojobpf_ktime_get_ns_v1()
"""
# %data and %end are the packet's bounds as 64-bit addresses.
BOUNDS = """
  %data32 = load i32, ptr %ctx
  %data = zext i32 %data32 to i64
  %endptr = getelementptr i8, ptr %ctx, i64 4
  %end32 = load i32, ptr %endptr
  %end = zext i32 %end32 to i64
"""
STORE = f"\n  %r = call i64 @{UPDATE}(i64 1, i64 %v, i64 0)\n  ret i32 2"


def module(body, *, declarations=DECLARATIONS, entry="entry", extra=""):
    return f"""\
source_filename = "general.mojo"
target datalayout = "{LAYOUT}"
target triple = "x86_64-unknown-linux-gnu"
{declarations}
define dso_local i32 @{entry}(ptr %ctx) #0 {{
start:
{body}
}}
{extra}
{ATTRS}
"""


def spec(**changes):
    return {
        "schema_version": 1, "entry": "entry", "program_type": "xdp",
        "section": "xdp", "kernel_license": "Apache-2.0 WITH LLVM-exception",
        "subprograms": False, "maps": [], **changes,
    }


def lower(tmp_path, text, request=None, *extra):
    source, output = tmp_path / "in.ll", tmp_path / "out.ll"
    request_path, report_path = tmp_path / "spec.json", tmp_path / "report"
    source.write_text(text)
    output.unlink(missing_ok=True)
    request_path.write_text(json.dumps(request or spec()))
    result = run([
        lower_tool(), "--mode", "general", "--input", source, "--output",
        output, "--spec", request_path, "--report", report_path, *extra,
    ])
    report = (
        json.loads(report_path.read_text()) if report_path.exists() else None
    )
    return result, report, output


def accepted(tmp_path, text, request=None, *, runs=True):
    """Lower and assemble; return the report and the object's path."""
    result, report, output = lower(tmp_path, text, request)
    assert result.returncode == 0, result.stderr
    assert report["ok"] is True and report["diagnostics"] == []
    assert report["output_digest"] == digest(output)
    built = tmp_path / "out.o"
    section = (request or spec())["section"]
    # Like the driver: a second run if Linux 6.6 would refuse a loop.
    for flags in ((), KEEP_BLOCK_ORDER):
        checked([llvm_tool("llc"), "-mtriple=bpfel", "-mcpu=v3",
                 "-filetype=obj", *flags, output, "-o", built])
        machine = Machine(built, section=section)
        if machine.refused_back_edge() is None:
            break
    assert machine.refused_back_edge() is None
    # The interpreter faults when the program uses a register or stack byte
    # that it never set.
    for name in machine.maps:
        _, key_size, value_size, _ = machine.facts[name]
        machine.insert(name, (1).to_bytes(key_size, "little"),
                       bytes(value_size))
    if runs:
        machine.run(
            bytes(range(200)), None if section == "xdp" else bytes(192)
        )
    return report, built


def results(tmp_path, text):
    """What the program returns and leaves in the map."""
    _, built = accepted(tmp_path, text)
    machine = Machine(built)
    code = machine.run(bytes(64))
    return code, machine.read_map("m") if "m" in machine.maps else {}


def refused(tmp_path, text, code, *words, line=None, request=None):
    result, report, output = lower(tmp_path, text, request)
    assert result.returncode == 4, (result.returncode, result.stderr)
    assert report["ok"] is False and not output.exists()
    (item,) = report["diagnostics"]
    assert item["code"] == code, item
    assert item["stage"] == "adapter.audit" and item["remedy"], item
    for word in words:
        assert word in item["explanation"], item
    if line is not None:
        number = int(item["location"].removeprefix("line "))
        assert line in text.splitlines()[number - 1], item


# --- kernel addresses ----------------------------------------------------

def value(expression):
    """Store the value named %v, computed by ``expression``, in a map."""
    return module(BOUNDS + expression + STORE)


@pytest.mark.parametrize("expression", [
    "  %v = sub i64 %end, %data",
    "  %n = xor i64 %data, -1\n  %v = add i64 %end, %n",
    "  %a = add i64 %data, 14\n  %v = sub i64 %a, %data",
    "  %l = sub i32 %end32, %data32\n  %v = zext i32 %l to i64",
    "  %a = trunc i64 %data to i32\n  %b = trunc i64 %end to i32\n"
    "  %l = sub i32 %b, %a\n  %t = trunc i32 %l to i16\n"
    "  %v = sext i16 %t to i64",
    "  %c = icmp ugt i64 %end, %data\n  %v = zext i1 %c to i64",
    "  %p = call ptr asm \"\", \"=r,0\"(i64 %data)\n"
    "  %b = load i8, ptr %p\n  %v = zext i8 %b to i64",
    "  %q = getelementptr i8, ptr %ctx, i64 12\n"
    "  %i = load i32, ptr %q\n  %v = zext i32 %i to i64",
    f"  %h = call i64 @{LOOKUP}(i64 1)\n"
    "  %p = call ptr asm \"\", \"=r,0\"(i64 %h)\n"
    "  %v = load i64, ptr %p",
], ids=["length", "length-by-complement", "offset", "length-32",
        "length-of-low-halves", "comparison",
        "packet-byte", "context-number", "map-value"])
def test_numbers_may_be_stored(tmp_path, expression):
    # The kernel refuses "^=" on an address, and a lookup without a test.
    runs = "xor" not in expression and LOOKUP not in expression
    accepted(tmp_path, value(expression), runs=runs)


@pytest.mark.parametrize("expression", [
    "  %v = add i64 %data, 4",
    "  %v = sub i64 0, %data",
    "  %v = add i64 %data, %end",
    "  %v = xor i64 %data, 255",
    "  %v = lshr i64 %data, 12",
    "  %t = trunc i64 %data to i16\n  %v = zext i16 %t to i64",
    "  %c = icmp eq i64 %end, 0\n"
    "  %v = select i1 %c, i64 %data, i64 0",
    "  %v = ptrtoint ptr %ctx to i64",
    "  %a = alloca i64\n  %v = ptrtoint ptr %a to i64",
    f"  %v = call i64 @{LOOKUP}(i64 1)",
    f"  %v = ptrtoint ptr @{LOOKUP} to i64",
    "  %q = getelementptr i8, ptr %ctx, i64 %end\n"
    "  %i = load i32, ptr %q\n  %v = zext i32 %i to i64",
    "  %a = ptrtoint ptr %ctx to i64\n  %m = and i64 %a, -8\n"
    "  %q = inttoptr i64 %m to ptr\n  %i = load i32, ptr %q\n"
    "  %v = zext i32 %i to i64",
    "  %v = load i64, ptr %ctx",
    "  %t = trunc i64 %data to i16\n  %z = zext i16 %t to i64\n"
    "  %v = sub i64 %data, %z",
    "  %t = trunc i64 %data to i48\n  %z = zext i48 %t to i64\n"
    "  %v = sub i64 %data, %z",
    "  %o = add i32 %data32, 14\n  %z = zext i32 %o to i64\n"
    "  %v = sub i64 %data, %z",
    "  %s = sext i32 %data32 to i64\n  %v = sub i64 %data, %s",
    "  %b = load i8, ptr %ctx\n  %z = zext i8 %b to i64\n"
    "  %v = sub i64 %data, %z",
    "  %w = load i64, ptr %ctx\n  %v = sub i64 %w, %data",
    "  %q = getelementptr i8, ptr %ctx, i64 2\n"
    "  %w = load i32, ptr %q\n  %z = zext i32 %w to i64\n"
    "  %v = sub i64 %data, %z",
    "  %q = getelementptr i8, ptr %ctx, i64 24\n  %v = load i64, ptr %q",
    "  %q = inttoptr i64 4096 to ptr\n  %v = load i64, ptr %q",
    "  %v = call i64 @llvm.umax.i64(i64 %data, i64 1)",
    "  %v = call i64 @llvm.fshl.i64(i64 %data, i64 %data, i64 7)",
], ids=["packet", "negated", "sum", "masked", "shifted", "truncated",
        "selected", "context", "stack", "map-value", "function",
        "context-at-variable-offset", "context-realigned", "both-words",
        "low-16-difference", "low-48-difference", "low-32-difference",
        "sign-extended-difference", "context-byte-difference",
        "both-words-difference", "unaligned-word-difference",
        "past-the-context", "unknown-memory", "maximum", "rotated"])
def test_addresses_may_not_be_stored(tmp_path, expression):
    refused(tmp_path, value(expression), "MBPF316", "kernel address",
            line=f"@{UPDATE}(i64 1, i64 %v")


def test_an_address_from_one_of_two_paths(tmp_path):
    refused(tmp_path, module(BOUNDS + f"""\
  br label %loop
loop:
  %v = phi i64 [ 0, %start ], [ %next, %loop ]
  %next = phi i64 [ 1, %start ], [ %data, %loop ]
  %r = call i64 @{UPDATE}(i64 1, i64 %v, i64 0)
  %again = icmp ult i64 %v, 9
  br i1 %again, label %loop, label %done
done:
  ret i32 2"""), "MBPF316", "'m'")


@pytest.mark.parametrize("operands,where", [
    ("i64 %data, i64 1, i64 0", "key"),
    ("i64 1, i64 1, i64 %data", "flag"),
])
def test_addresses_as_key_or_flags(tmp_path, operands, where):
    refused(tmp_path, module(
        BOUNDS + f"  %r = call i64 @{UPDATE}({operands})\n  ret i32 2"
    ), "MBPF316", where)


def test_address_returned(tmp_path):
    refused(tmp_path, module(BOUNDS + "  ret i32 %data32"),
            "MBPF316", "return", line="ret i32 %data32")


def test_the_line_where_a_returned_address_is_made(tmp_path):
    # The one return of the function has the line of the first.
    refused(tmp_path, module(BOUNDS + """\
  %low = and i32 %data32, 2147483647
  %far = icmp ugt i64 %end, 5
  br i1 %far, label %out, label %join
out:
  br label %join
join:
  %r = phi i32 [ 1, %start ], [ %low, %out ]
  ret i32 %r"""), "MBPF316", "return", line="%low = and")


def test_addresses_through_a_function_that_is_not_inlined(tmp_path):
    extra = ("define internal i64 @same(i64 %x) #1 {\n  ret i64 %x\n}\n"
             "attributes #1 = { noinline }")
    call = "  %%v = call i64 @same(i64 %s)" + STORE.replace("%", "%%")
    request = spec(subprograms=True)
    refused(tmp_path, module(BOUNDS + call % "%data", extra=extra),
            "MBPF316", request=request)
    accepted(tmp_path, module(BOUNDS + call % "7", extra=extra), request)


def test_copy_out_of_the_context(tmp_path):
    refused(tmp_path, module("""\
  %a = alloca [16 x i8]
  call void @llvm.memcpy.p0.p0.i64(ptr %a, ptr %ctx, i64 16, i1 false)
  ret i32 2"""), "MBPF316", "stored", line="@llvm.memcpy")


CONTEXTS = [
    ("xdp", "xdp"), ("tc", "classifier"), ("socket", "socket"),
    ("tracepoint", "tracepoint/syscalls/sys_enter_getpid"),
    ("uprobe", "uprobe"),
]
SK_BUFF = ("tc", "socket")


@pytest.mark.parametrize("kind,offset,width,address", [
    ("xdp", 0, 32, True), ("xdp", 8, 32, True), ("xdp", 12, 32, False),
    ("xdp", 20, 32, False), ("xdp", 20, 64, True),
    *((kind, *row) for kind in SK_BUFF for row in (
        (0, 32, False), (72, 32, False), (72, 64, True), (76, 32, True),
        (80, 32, True), (84, 32, False), (140, 32, True), (144, 64, True),
        (152, 64, False), (168, 64, True), (172, 32, True),
        (176, 32, False), (184, 64, False), (192, 32, True),
    )),
    ("tracepoint", 0, 64, True), ("tracepoint", 4, 32, True),
    ("tracepoint", 8, 32, False), ("tracepoint", 16, 64, True),
    ("uprobe", 0, 64, False), ("uprobe", 112, 64, False),
    ("uprobe", 160, 64, False), ("uprobe", 168, 64, True),
])
def test_what_each_context_exposes(tmp_path, kind, offset, width, address):
    text = module(f"""\
  %q = getelementptr i8, ptr %ctx, i64 {offset}
  %i = load i{width}, ptr %q
  %v = {"zext i32 %i to i64" if width == 32 else "add i64 %i, 0"}""" + STORE)
    request = spec(program_type=kind, section=dict(CONTEXTS)[kind])
    if address:
        refused(tmp_path, text, "MBPF316", request=request)
    else:
        accepted(tmp_path, text, request)


def test_every_program_type_of_the_manifest_is_known():
    pairs = {pair for profile in SUPPORTED_PROFILES.values()
             for pair in profile.allowed_pairs}
    assert pairs == set(CONTEXTS)


@pytest.mark.parametrize("change", [
    {"program_type": "kprobe", "section": "kprobe"},
    {"program_type": "tracepoint", "section": "tracepoint/skb/kfree_skb"},
])
def test_unknown_program_types_are_refused(tmp_path, change):
    result, report, output = lower(
        tmp_path, module("  %v = add i64 1, 1" + STORE), spec(**change))
    assert result.returncode == 2 and "MBPF202" in result.stderr
    assert change["section"] in result.stderr
    assert report is None and not output.exists()


VOID = """\
define internal void @put(ptr %p, i64 %v) #1 {
  store i64 %v, ptr %p
  ret void
}
attributes #1 = { noinline }
"""


@pytest.mark.parametrize("argument,address", [
    ("%data", True), ("%length", False),
])
def test_arguments_of_a_void_function(tmp_path, argument, address):
    text = module(BOUNDS + f"""\
  %length = sub i64 %end, %data
  %h = call i64 @{LOOKUP}(i64 1)
  %p = call ptr asm "", "=r,0"(i64 %h)
  call void @put(ptr %p, i64 {argument})
  ret i32 2""", extra=VOID)
    request = spec(subprograms=True)
    if address:
        refused(tmp_path, text, "MBPF316", "stored", line="store i64 %v",
                request=request)
    else:
        accepted(tmp_path, text, request, runs=False)  # no test for null


READER = """\
define internal i64 @read(ptr %p) #1 {
  %q = getelementptr i8, ptr %p, i64 12
  %i = load i32, ptr %q
  %z = zext i32 %i to i64
  ret i64 %z
}
attributes #1 = { noinline }
"""


@pytest.mark.parametrize("first,second,number", [
    ("%ctx", "%ctx", True), ("%ctx", "%next", False), ("%ctx", "%p", False),
], ids=["context", "context-plus-four", "other-memory"])
def test_context_fields_in_a_function_that_is_not_inlined(
        tmp_path, first, second, number):
    text = module(BOUNDS + f"""\
  %next = getelementptr i8, ptr %ctx, i64 4
  %p = call ptr asm "", "=r,0"(i64 %data)
  %a = call i64 @read(ptr {first})
  %b = call i64 @read(ptr {second})
  %v = add i64 %a, %b""" + STORE, extra=READER)
    request = spec(subprograms=True)
    if number:
        accepted(tmp_path, text, request)
    else:
        refused(tmp_path, text, "MBPF316", "context field", "every call",
                line=f"@{UPDATE}", request=request)


@pytest.mark.parametrize("passed, access, words", [
    (0, "%v = load i64, ptr %q", None),
    (8, "%v = load i32, ptr %q", ["read 4 bytes at byte 16"]),
    (0, "store i64 7, ptr %q", None),
    (8, "store i64 7, ptr %q", ["write 8 bytes at byte 16"]),
    (-16, "store i64 7, ptr %q", ["write outside"]),
    (8, "call void @llvm.memset.p0.i64(ptr %q, i8 0, i64 4, i1 false)",
     ["write 4 bytes at byte 16"]),
], ids=["read", "read-past", "write", "write-past", "write-before", "set"])
def test_such_a_function_stays_inside_the_variable_it_gets(
        tmp_path, passed, access, words):
    text = module(f"""\
  %a = alloca [2 x i64]
  %p = getelementptr i8, ptr %a, i64 {passed}
  call void @use(ptr %a)
  call void @use(ptr %p)
  %v = load i64, ptr %a""" + STORE, extra=f"""\
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
define internal void @use(ptr %p) #1 {{
  %q = getelementptr i8, ptr %p, i64 8
  {access}
  ret void
}}
attributes #1 = {{ noinline }}
""")
    request = spec(subprograms=True)
    if words is None:
        accepted(tmp_path, text, request)
    else:
        refused(tmp_path, text, "MBPF314", "local variable of 16 bytes",
                *words, line=access, request=request)


def test_such_a_function_may_test_how_much_it_got(tmp_path):
    # The second argument says how many elements the variable has.
    accepted(tmp_path, module("""\
  %one = alloca i64
  %two = alloca [2 x i64]
  call void @last(ptr %one, i64 1)
  call void @last(ptr %two, i64 2)
  %v = load i64, ptr %two""" + STORE, extra="""\
define internal void @last(ptr %p, i64 %count) #1 {
  store i64 7, ptr %p
  %more = icmp ugt i64 %count, 1
  br i1 %more, label %second, label %done
second:
  %q = getelementptr i8, ptr %p, i64 8
  store i64 8, ptr %q
  br label %done
done:
  ret void
}
attributes #1 = { noinline }
"""), spec(subprograms=True))


@pytest.mark.parametrize("test", [
    "%c = icmp ult i64 %count, 60", "%c = icmp eq ptr %p, null",
])
def test_a_condition_does_not_help_if_no_variable_is_large_enough(
        tmp_path, test):
    refused(tmp_path, module("""\
  %one = alloca i64
  %two = alloca i64
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  store i64 %n, ptr %one
  store i64 %n, ptr %two
  call void @last(ptr %one, i64 %n)
  call void @last(ptr %two, i64 %n)
  %v = load i64, ptr %two""" + STORE, extra=f"""\
define internal void @last(ptr %p, i64 %count) #1 {{
  {test}
  br i1 %c, label %done, label %second
second:
  %q = getelementptr i8, ptr %p, i64 8
  store i64 8, ptr %q
  br label %done
done:
  ret void
}}
attributes #1 = {{ noinline }}
"""), "MBPF314", "8 bytes at byte 8", "local variable of 8 bytes",
            line="store i64 8, ptr %q", request=spec(subprograms=True))


def test_the_packet_pointer_stays_an_address_in_such_a_function(tmp_path):
    refused(tmp_path, module(
        "  %v = call i64 @read(ptr %ctx)" + STORE,
        extra=READER.replace("i64 12", "i64 4"),
    ), "MBPF316", "kernel address", request=spec(subprograms=True))


def test_unset_field_of_a_choice_is_zero(tmp_path):
    accepted(tmp_path, module("""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %c = icmp ugt i64 %n, 9
  %full = insertvalue { i64, i1 } { i64 undef, i1 true }, i64 %n, 0
  %both = select i1 %c, { i64, i1 } %full, { i64, i1 } { i64 undef, i1 false }
  %v = extractvalue { i64, i1 } %both, 0""" + STORE))


def test_context_copied_by_a_void_function(tmp_path):
    refused(tmp_path, module(f"""\
  %h = call i64 @{LOOKUP}(i64 1)
  %p = call ptr asm "", "=r,0"(i64 %h)
  call void @copy(ptr %p, ptr %ctx)
  ret i32 2""", extra="""\
define internal void @copy(ptr %p, ptr %q) #1 {
  call void @llvm.memcpy.p0.p0.i64(ptr %p, ptr %q, i64 8, i1 false)
  ret void
}
attributes #1 = { noinline }
"""), "MBPF316", "stored", line="@llvm.memcpy",
            request=spec(subprograms=True))


STORE_BYTES = "__mojobpf_skb_store_bytes_v1"


@pytest.mark.parametrize("arguments", [
    "ptr %ctx, i32 0, ptr %ctx, i32 8, i64 0",
    "ptr %ctx, i32 %data32, ptr %cell, i32 8, i64 0",
    "ptr %ctx, i32 0, ptr %cell, i32 8, i64 %data",
], ids=["context-as-data", "offset", "flags"])
def test_addresses_as_helper_arguments(tmp_path, arguments):
    data = ("  %q = getelementptr i8, ptr %ctx, i64 76\n"
            "  %data32 = load i32, ptr %q\n"
            "  %data = zext i32 %data32 to i64\n"
            "  %cell = alloca i64\n  store i64 1, ptr %cell\n")
    refused(tmp_path, module(
        data + f"  %s = call i64 @{STORE_BYTES}({arguments})\n"
        "  %v = add i64 %s, 0" + STORE,
        declarations=DECLARATIONS
        + f"declare i64 @{STORE_BYTES}(ptr, i32, ptr, i32, i64)\n",
    ), "MBPF316", "helper", line="@" + STORE_BYTES,
        request=spec(program_type="tc", section="classifier"))


# --- memory that a helper reads or writes ---------------------------------

LOAD_BYTES = "__mojobpf_skb_load_bytes_v1"
CLASSIFIER = spec(program_type="tc", section="classifier")
# %length is any number, %index one of 0 to 3, and %near any address of the
# 16 bytes at %cell. %other lies beside it on the stack.
MEMORY = """
  %other = alloca [2 x i64]
  %cell = alloca [2 x i64]
  store i64 -1, ptr %other
  store i64 7, ptr %cell
  %mark = getelementptr i8, ptr %ctx, i64 8
  %length = load i32, ptr %mark
  %index = and i32 %length, 3
  %wide = zext i32 %index to i64
  %middle = getelementptr i8, ptr %cell, i64 12
  %element = getelementptr [4 x i32], ptr %cell, i64 0, i64 %wide
"""


def copies(helper, pointer, length, before="", after=""):
    """A program that passes local memory to a packet helper."""
    flags = ", i64 0" if helper == STORE_BYTES else ""
    return module(
        MEMORY + before
        + f"  %s = call i64 @{helper}(ptr %ctx, i32 0, ptr {pointer}, "
        f"i32 {length}{flags})\n" + after
        + "  %keep = load i64, ptr %other\n  %v = add i64 %s, %keep" + STORE,
        declarations=DECLARATIONS
        + f"declare i64 @{STORE_BYTES}(ptr, i32, ptr, i32, i64)\n"
        f"declare i64 @{LOAD_BYTES}(ptr, i32, ptr, i32)\n",
    )




@pytest.mark.parametrize("helper", [STORE_BYTES, LOAD_BYTES])
@pytest.mark.parametrize("pointer, length, before", [
    ("%cell", "16", ""),
    ("%middle", "4", ""),
    ("%element", "4", ""),
    ("%cell", "%n", "  %m = and i32 %length, 15\n"
     "  %n = call i32 @llvm.umax.i32(i32 %m, i32 1)\n"),
    ("%cell", "%n", "  %m = and i32 %length, 15\n  %n = add i32 %m, 1\n"),
    ("%cell", "%n", "  %m = urem i32 %length, 16\n  %n = add i32 %m, 1\n"),
    ("%cell", "%n", "  %m = call i32 @llvm.umin.i32(i32 %length, i32 16)\n"
     "  %n = call i32 @llvm.umax.i32(i32 %m, i32 1)\n"),
    ("%cell", "%n", "  %m = call i32 @llvm.smin.i32(i32 %length, i32 16)\n"
     "  %n = call i32 @llvm.smax.i32(i32 %m, i32 1)\n"),
    ("%cell", "%n", "  %m = lshr i32 %length, 28\n  %n = add i32 %m, 1\n"),
    ("%cell", "%n", "  %b = load i8, ptr %cell\n  %c = and i8 %b, 15\n"
     "  %m = zext i8 %c to i32\n  %n = add i32 %m, 1\n"),
    ("%cell", "%n", "  %t = icmp ugt i32 %length, 15\n"
     "  %m = select i1 %t, i32 15, i32 %length\n  %n = add i32 %m, 1\n"),
    ("%element", "%n", "  %m = and i32 %length, 3\n  %n = add i32 %m, 1\n"),
], ids=["whole", "middle", "element", "maximum", "and-plus-one", "remainder",
        "umin", "smin", "shift", "byte", "select", "element-and-length"])
def test_helper_memory_inside_a_variable(
        tmp_path, helper, pointer, length, before):
    text = copies(helper, pointer, length, before)
    result, _, output = lower(tmp_path, text, CLASSIFIER)
    assert result.returncode == 0, result.stderr
    built = tmp_path / "out.o"
    checked([llvm_tool("llc"), "-mtriple=bpfel", "-mcpu=v3", "-filetype=obj",
             output, "-o", built])
    for mark in (0, 1, 2, 3, 5, 16, 0x10000007, 0xFFFFFFFF):
        machine = Machine(built, section="classifier")
        context = bytearray(192)
        context[8:12] = mark.to_bytes(4, "little")
        assert machine.run(bytes(range(64)), context) == 2
        # The variable beside it still holds what the program wrote.
        assert machine.read_map("m")[1] == (1 << 64) - 1


@pytest.mark.parametrize("helper, verb", [
    (STORE_BYTES, "read"), (LOAD_BYTES, "write"),
])
@pytest.mark.parametrize("pointer, length, before, word", [
    ("%cell", "17", "", "17 bytes"),
    ("%cell", "-1", "", "4294967295 bytes"),
    ("%middle", "5", "", "5 bytes"),
    ("%element", "5", "", "5 bytes"),
    ("%p", "4", "  %p = getelementptr i8, ptr %cell, i64 -4\n", "outside"),
    ("%p", "4", "  %w = zext i32 %length to i64\n"
     "  %p = getelementptr i32, ptr %cell, i64 %w\n", "outside"),
    ("%p", "16", "  %t = icmp eq i32 %length, 0\n"
     "  %p = select i1 %t, ptr %cell, ptr %middle\n", "16 bytes"),
    ("%cell", "%length", "", "not limited"),
    ("%cell", "%n", "  %n = and i32 %length, 31\n", "31 bytes"),
    ("%cell", "%n", "  %n = call i32 @llvm.smin.i32(i32 %length, i32 16)\n",
     "can be negative"),
    ("%element", "8", "", "may "),
    ("%element", "8", "", "at byte 0 to 12"),
    ("%cell", "%n", "  %d = udiv i32 1, %length\n  %n = mul i32 %d, 32\n",
     "not limited"),
    ("%cell", "%n", "  %b = icmp ne i32 %length, 0\n"
     "  call void @llvm.assume(i1 %b)\n"
     "  %n = sub nuw i32 16, %length\n", "not limited"),
    ("%p", "4", "  %a = ptrtoint ptr %cell to i64\n  %b = add i64 %a, 16\n"
     "  %p = inttoptr i64 %b to ptr\n", "computed"),
    ("%p", "4", "  %a = ptrtoint ptr %cell to i64\n"
     "  %p = call ptr asm \"\", \"=r,0\"(i64 %a)\n", "computed"),
], ids=["longer", "negative", "middle", "element", "before", "index",
        "one-of-two", "any-length", "mask", "signed-minimum",
        "may", "positions", "divisor",
        "promise", "integer", "hidden"])
def test_helper_memory_outside_a_variable(
        tmp_path, helper, verb, pointer, length, before, word):
    refused(tmp_path, copies(helper, pointer, length, before), "MBPF314",
            verb, word, line="@" + helper, request=CLASSIFIER)


# Tests of %length, and %bit, which says nothing about its size.
SMALL = """\
  %a = icmp ult i32 %length, 17
  %b = icmp ne i32 %length, 0
  %na = icmp uge i32 %length, 17
  %nb = icmp eq i32 %length, 0
  %not = xor i1 %nb, true
  %bits = and i32 %length, 65536
  %bit = icmp eq i32 %bits, 0
"""


@pytest.mark.parametrize("test, targets, word", [
    ("and i1 %a, %b", "yes, no", None),
    ("select i1 %a, i1 %b, i1 false", "yes, no", None),
    ("or i1 %na, %nb", "no, yes", None),
    ("and i1 %a, %not", "yes, no", None),
    ("and i1 %a, %nb", "yes, no", "is 0"),
    ("and i1 %a, %bit", "yes, no", "can be 0"),
    ("and i1 %b, %bit", "yes, no", "not limited"),
    ("or i1 %a, %b", "yes, no", "not limited"),
    ("or i1 %b, %bit", "yes, no", "not limited"),
    ("and i1 %na, %nb", "no, yes", "not limited"),
    ("icmp sle i32 %length, 16", "yes, no", "can be negative"),
])
def test_helper_length_that_a_branch_limits(tmp_path, test, targets, word):
    targets = targets.replace(", ", ", label %")
    text = copies(
        STORE_BYTES, "%cell", "%length",
        SMALL + f"  %t = {test}\n  br i1 %t, label %{targets}\nyes:\n",
        "  br label %join\nno:\n  br label %join\njoin:\n"
        "  %s2 = phi i64 [ %s, %yes ], [ 0, %no ]\n",
    ).replace("add i64 %s,", "add i64 %s2,")
    if word is None:
        result, _, _ = lower(tmp_path, text, CLASSIFIER)
        assert result.returncode == 0, result.stderr
    else:
        refused(tmp_path, text, "MBPF314", word, request=CLASSIFIER)


def counted(test, step="add i32 %i, 1", start="0", place="%i",
            pointer="getelementptr [4 x i32], ptr %cell, i64 0, i64 %w"):
    """Copy the part of the variable that a loop counter chooses."""
    return copies(STORE_BYTES, "%p", "4", f"""\
  br label %head
head:
  %i = phi i32 [ {start}, %start ], [ %next, %tail ]
  %more = icmp {test}
  br i1 %more, label %body, label %out
body:
  %w = zext i32 {place} to i64
  %p = {pointer}
""", f"""\
  br label %tail
tail:
  %next = {step}
  br label %head
out:
""").replace("%v = add i64 %s,", "%v = add i64 0,")


@pytest.mark.parametrize("test, changes", [
    ("ult i32 %i, 4", {}),
    ("slt i32 %i, 4", {}),
    ("sle i32 %i, 3", {"step": "add nsw i32 %i, 2"}),
    ("slt i32 %i, 40", {
        "step": "add i32 %i, 10",
        "pointer": "getelementptr i8, ptr %cell, i64 3"}),
])
def test_helper_memory_that_a_loop_counts(tmp_path, test, changes):
    result, _, output = lower(tmp_path, counted(test, **changes), CLASSIFIER)
    assert result.returncode == 0, result.stderr
    built = tmp_path / "out.o"
    checked([llvm_tool("llc"), "-mtriple=bpfel", "-mcpu=v3", "-filetype=obj",
             output, "-o", built])
    machine = Machine(built, section="classifier")
    assert machine.run(bytes(64), bytes(192)) == 2


PART = "getelementptr [4 x i32], ptr %cell, i64 0, i64 "
MOVED = "%i to i64\n  %m = add i32 %i, {}\n  %x = zext i32 %m"


@pytest.mark.parametrize("test, changes, word", [
    ("ne i32 %i, 4", {"step": "add i32 %i, 3"}, "outside"),
    ("slt i32 %i, 4", {"start": "-1"}, "outside"),
    ("slt i32 %i, 4", {"step": "add i32 %i, -1"}, "outside"),
    ("slt i32 %i, 2147483647", {"step": "add i32 %i, 5"}, "outside"),
    ("sle i32 %i, 4", {}, "at byte 0 to 16"),
    ("slt i32 %length, 4", {}, "outside"),
    ("slt i32 %i, 4", {"step": "add i32 %length, 1"}, "outside"),
    ("slt i32 %i, 4", {
        "step": "add i32 %j, 1",
        "pointer": PART + "%w\n  %j = add i32 %i, 1"}, "outside"),
    # %i is -3, then 2147483644; the part is %i + 3.
    ("slt i32 %i, 2147483647", {
        "start": "-3", "step": "add i32 %i, 2147483647",
        "place": MOVED.format(3), "pointer": PART + "%x"}, "outside"),
    # %i goes from 2**31 - 2 to 2**31 + 15; the part is that minus the start.
    ("ult i32 %i, 2147483664", {
        "start": "2147483646", "place": MOVED.format(-2147483646),
        "pointer": PART + "%x"}, "outside"),
], ids=["not-equal", "below", "downwards", "overflow", "one-too-many",
        "another-number", "from-another-number", "twice-a-round",
        "signed-overflow", "past-the-signed-end"])
def test_helper_memory_that_a_loop_does_not_limit(
        tmp_path, test, changes, word):
    refused(tmp_path, counted(test, **changes), "MBPF314", word,
            request=CLASSIFIER)


def test_a_loop_counter_after_the_loop(tmp_path):
    """It is 4 then, one more than in any round."""
    text = copies(STORE_BYTES, "%p", "4", """\
  br label %head
head:
  %i = phi i32 [ 0, %start ], [ %next, %tail ]
  %more = icmp slt i32 %i, 4
  br i1 %more, label %tail, label %out
tail:
  %next = add i32 %i, 1
  br label %head
out:
  %w = zext i32 %i to i64
  %p = getelementptr i32, ptr %cell, i64 %w
""")
    refused(tmp_path, text, "MBPF314", "at byte 16", request=CLASSIFIER)


def test_a_number_from_the_round_before(tmp_path):
    """%n is what %next was, before the test that limits %next now."""
    text = copies(STORE_BYTES, "%cell", "%n", """\
  br label %head
head:
  %n = phi i32 [ 1, %start ], [ %next, %tail ]
  %at = getelementptr i32, ptr %ctx, i64 3
  %next = load i32, ptr %at
  %low = add i32 %next, -1
  %small = icmp ult i32 %next, 17
  br i1 %small, label %half, label %tail
half:
  %some = icmp ne i32 %next, 0
  br i1 %some, label %copy, label %tail
copy:
""", """\
  br label %tail
tail:
  %more = icmp eq i32 %next, 99
  br i1 %more, label %head, label %out
out:
""").replace("%v = add i64 %s,", "%v = add i64 0,")
    refused(tmp_path, text, "MBPF314", "not limited", request=CLASSIFIER)


def test_a_number_that_is_too_far_away_to_follow(tmp_path):
    chain = "  %n0 = add i32 %length, 0\n" + "".join(
        f"  %a{i} = getelementptr i32, ptr %ctx, i64 {i % 8}\n"
        f"  %l{i} = load i32, ptr %a{i}\n"
        f"  %n{i} = add i32 %n{i - 1}, %l{i}\n" for i in range(1, 16))
    # The limit of the other choice must not stand for both.
    chain += ("  %odd = trunc i32 %length to i1\n"
              "  %n = select i1 %odd, i32 %n15, i32 8\n")
    refused(tmp_path, copies(STORE_BYTES, "%cell", "%n", chain), "MBPF314",
            "not limited", request=CLASSIFIER)


@pytest.mark.parametrize("length, word", [
    ("0", "is 0"), ("%n", "can be 0"),
])
@pytest.mark.parametrize("helper", [STORE_BYTES, LOAD_BYTES])
def test_a_length_of_0(tmp_path, helper, length, word):
    text = copies(helper, "%cell", length, "  %n = and i32 %length, 15\n")
    refused(tmp_path, text, "MBPF314", word, "kernel refuses",
            line="@" + helper, request=CLASSIFIER)


@pytest.mark.parametrize("position, most", [(0, 16), (8, 8), (15, 1)])
def test_the_remedy_is_right_where_the_helper_begins(
        tmp_path, position, most):
    at = f"  %p = getelementptr i8, ptr %cell, i64 {position}\n"
    _, report, _ = lower(
        tmp_path, copies(STORE_BYTES, "%p", "%length", at), CLASSIFIER)
    (item,) = report["diagnostics"]
    assert f"max(min(length, {most}), 1)" in item["remedy"], item
    assert f"(length & {most - 1}) + 1" in item["remedy"], item
    assert "length ==" not in item["remedy"], item


def test_helper_memory_that_two_paths_reach(tmp_path):
    choice = """\
  %odd = trunc i32 %length to i1
  %x = select i1 %odd, ptr %cell, ptr %middle
  %y = select i1 %odd, ptr %x, ptr %cell
  %z = select i1 %odd, ptr %y, ptr %x
"""
    accepted(tmp_path, copies(STORE_BYTES, "%z", "4", choice), CLASSIFIER)
    # The second way to %x has another offset.
    refused(tmp_path, copies(STORE_BYTES, "%w", "4", choice + """\
  %far = getelementptr i8, ptr %x, i64 1
  %w = select i1 %odd, ptr %x, ptr %far
"""), "MBPF314", "at byte 13", request=CLASSIFIER)


def test_helper_memory_chosen_in_a_loop(tmp_path):
    """The index is small in this round; the pointer has that of the last."""
    text = copies(STORE_BYTES, "%p", "4", """\
  br label %head
head:
  %p = phi ptr [ %cell, %start ], [ %q, %tail ]
  %at = getelementptr i32, ptr %ctx, i64 3
  %next = load i32, ptr %at
  %far = zext i32 %next to i64
  %q = getelementptr i32, ptr %cell, i64 %far
  %small = icmp ult i32 %next, 4
  br i1 %small, label %copy, label %tail
copy:
""", """\
  br label %tail
tail:
  %more = icmp eq i32 %next, 9
  br i1 %more, label %head, label %out
out:
""").replace("%v = add i64 %s,", "%v = add i64 0,")
    refused(tmp_path, text, "MBPF314", "position", request=CLASSIFIER)


def test_helper_memory_that_the_kernel_knows(tmp_path):
    """The verifier compares map values and packets with their ends."""
    text = copies(STORE_BYTES, "%p", "%n", f"""\
  %n = call i32 @llvm.umax.i32(i32 %length, i32 1)
  %found = call i64 @{LOOKUP}(i64 1)
  %p = inttoptr i64 %found to ptr
""")
    result, _, _ = lower(tmp_path, text, CLASSIFIER)
    assert result.returncode == 0, result.stderr


def test_helper_length_limited_only_after_the_call(tmp_path):
    text = copies(
        STORE_BYTES, "%cell", "%length", "",
        "  %t = icmp ule i32 %length, 16\n"
        "  br i1 %t, label %go, label %leave\nleave:\n  ret i32 0\ngo:\n")
    refused(tmp_path, text, "MBPF314", "not limited", request=CLASSIFIER)


def test_helper_length_limited_in_the_round_before(tmp_path):
    # The branch tests the length of the round before, not of this one.
    refused(tmp_path, copies(STORE_BYTES, "%cell", "%n", """\
  br label %head
head:
  %n = phi i32 [ 1, %start ], [ %next, %tail ]
""", """\
  %at = getelementptr i32, ptr %ctx, i64 3
  %next = load i32, ptr %at
  %small = icmp ule i32 %n, 16
  br i1 %small, label %tail, label %out
tail:
  br label %head
out:
"""), "MBPF314", "not limited", request=CLASSIFIER)


# --- functions and calls -------------------------------------------------

NOINLINE = "attributes #1 = { noinline }\n"
SUB = "define internal i64 @%s(i64 %%x) #1 {\n%s\n}\n"


def test_one_function_that_is_not_inlined(tmp_path):
    body = "  %v = call i64 @one(i64 1)" + STORE
    extra = NOINLINE + SUB % ("one", "  ret i64 %x")
    accepted(tmp_path, module(body, extra=extra), spec(subprograms=True))
    refused(tmp_path, module(body, extra=extra), "MBPF302", "'one'",
            "profile", line="call i64 @one")


@pytest.mark.parametrize("extra,code,word", [
    (SUB % ("one", "  %y = call i64 @one(i64 %x)\n  ret i64 %y"),
     "MBPF312", "calls itself"),
    (SUB % ("one", "  %y = call i64 @two(i64 %x)\n  ret i64 %y")
     + SUB % ("two", "  ret i64 %x"), "MBPF302", "'two'"),
    (SUB % ("one", f"  %y = call i64 @{LOOKUP}(i64 %x)\n  ret i64 0"),
     "MBPF303", "map or helper"),
    (SUB.replace("#1 ", "") % ("one", "  ret i64 %x"),
     "MBPF303", "not inlined"),
], ids=["recursion", "second", "map-access", "plain"])
def test_functions_that_are_not_inlined(tmp_path, extra, code, word):
    refused(tmp_path, module(
        "  %v = call i64 @one(i64 1)" + STORE, extra=NOINLINE + extra
    ), code, word, request=spec(subprograms=True))


def test_functions_take_five_arguments(tmp_path):
    parameters = ", ".join(f"i64 %x{i}" for i in range(6))
    refused(tmp_path, module(
        "  %v = call i64 @one(i64 1, i64 2, i64 3, i64 4, i64 5, i64 6)"
        + STORE,
        extra=NOINLINE + f"define internal i64 @one({parameters}) #1 {{\n"
        "  ret i64 %x5\n}\n",
    ), "MBPF302", "at most five", request=spec(subprograms=True))


def test_unreachable_functions_are_dropped(tmp_path):
    report, built = accepted(tmp_path, module(
        "  %v = add i64 1, 1" + STORE,
        extra="define internal double @unused(double %x) {\n"
              "  %y = fadd double %x, 1.0\n  ret double %y\n}\n",
    ))
    names = checked([llvm_tool("llvm-readelf"), "-s", built]).stdout
    assert "unused" not in names


@pytest.mark.parametrize("body,code,word", [
    ("  %f = inttoptr i64 7 to ptr\n  %v = call i64 %f()",
     "MBPF303", "indirect"),
    ("  %v = call i64 @memcmp(i64 1)", "MBPF303", "'memcmp'"),
    ("  %v = call i64 asm \"r0 = 7\", \"={r0}\"()", "MBPF306", "assembly"),
    ("  %v = call i64 asm sideeffect \"\", \"=r,0\"(i64 1)",
     "MBPF307", "no map"),
    ("  %v = call i64 asm sideeffect \"r0 = mojobpf_map0 ll\", \"={r0}\"()",
     "MBPF337", "MapHandle"),
    ("  %v = call i64 @__mojobpf_ktime_get_ns_v1(i64 1)",
     "MBPF313", "operands"),
    ("  %v = call i64 @__mojobpf_map_clear_v2.m.hash.8.8.4(i64 1)",
     "MBPF313", "not a map operation"),
    ("  %v = call i64 @__mojobpf_map_lookup_v2.m.hash.8(i64 1)",
     "MBPF313", "not a map operation"),
    ("  %v = call i64 @__mojobpf_map_delete_v2.m.hash.8.8.4(i32 1)",
     "MBPF313", "'m'"),
    ("  %v = call i64 @__mojobpf_map_delete_v2.x.hash.12.8.4(i64 1)",
     "MBPF313", "'x'"),
    ("  %v = call i64 @__mojobpf_map_delete_v2.x.hash.12.8.4(i96 1)",
     "MBPF313", "'x'"),
    ("  %v = call i64 @__mojobpf_map_delete_v2.x.hash.513.8.4(i64 1)",
     "MBPF335", "513 bytes"),
    ("  %v = call i64 @__mojobpf_map_delete_v2.x.hash.8.0.4(i64 1)",
     "MBPF335", "value of 0 bytes"),
    ("  %v = call i64 @__mojobpf_map_delete_v2.x.hash.8.8.4294967296"
     "(i64 1)", "MBPF335", "4294967296"),
], ids=["indirect", "unknown", "foreign-assembly", "kind-tag", "old-handle",
        "helper-operands", "operation", "short-symbol", "key-type",
        "key-size", "wide-key", "key-past-stack", "no-value", "entries"])
def test_calls(tmp_path, body, code, word):
    callee = body.split("@")[1].split("(")[0] if "@" in body else None
    arguments = body.rsplit("(", 1)[1].rstrip(")").split(" ")[0]
    declarations = "\n".join(
        line for line in DECLARATIONS.splitlines()
        if callee is None or f"@{callee}(" not in line
    )
    if callee:
        declarations += f"\ndeclare i64 @{callee}({arguments})"
    refused(tmp_path, module(body + STORE, declarations=declarations),
            code, word, line=body.splitlines()[-1].strip())


# --- maps ------------------------------------------------------------------

def many_maps(count):
    symbols = [
        f"__mojobpf_map_update_v2.m{i}.array.4.1.{i + 1}"
        for i in range(count)
    ]
    return module(
        "\n".join(f"  %r{i} = call i64 @{s}(i32 0, i8 1, i64 0)"
                  for i, s in enumerate(symbols)) + "\n  ret i32 2",
        declarations="\n".join(
            f"declare i64 @{s}(i32, i8, i64)" for s in symbols),
    )


def test_sixty_four_maps(tmp_path):
    report, built = accepted(tmp_path, many_maps(64))
    assert sorted(object_map_specs(str(built))) == sorted(
        (f"m{i}", 2, i + 1) for i in range(64)
    )
    assert len(report["maps"]) == 64
    refused(tmp_path, many_maps(65), "MBPF335", "64 maps", line="@__mojobpf_"
            "map_update_v2.m64.")


def test_an_entry_with_the_name_of_its_section(tmp_path):
    refused(tmp_path, module("  ret i32 2", entry="xdp"), "MBPF302",
            "'xdp'", "section", request=spec(entry="xdp"))


@pytest.mark.parametrize("name", [
    "_license", "llvm.used", "entry", "xdp", "license",
])
def test_names_the_object_already_has(tmp_path, name):
    symbol = f"__mojobpf_map_delete_v2.{name}.hash.8.8.4"
    refused(tmp_path, module(
        f"  %r = call i64 @{symbol}(i64 1)\n  ret i32 2",
        declarations=f"declare i64 @{symbol}(i64)",
    ), "MBPF335" if "." in name else "MBPF336", f"'{name}'")


def test_a_map_call_as_the_first_instruction(tmp_path):
    # New stack cells after it must still be in the entry's fixed frame.
    accepted(tmp_path, module(f"""\
  %h = call i64 @{LOOKUP}(i64 1)
  %c = icmp eq i64 %h, 0
  %v = zext i1 %c to i64""" + STORE))


# --- structs ---------------------------------------------------------------

FLOW_LOOKUP = "__mojobpf_map_lookup_v2.f.hash.8.16.4"
FLOW_UPDATE = "__mojobpf_map_update_v2.f.hash.8.16.4"
FLOW = f"""
declare i64 @{FLOW_LOOKUP}(ptr)
declare i64 @{FLOW_UPDATE}(ptr, ptr, i64)
"""


def flow(body):
    return module(BOUNDS + body, declarations=FLOW)


def test_struct_keys_and_values_by_address(tmp_path):
    _, built = accepted(tmp_path, flow(f"""\
  %k = alloca {{ i32, {{ i16, [2 x i8] }} }}
  %s = alloca {{ i64, i64 }}
  store {{ i32, {{ i16, [2 x i8] }} }} {{ i32 1, {{ i16, [2 x i8] }} {{
      i16 2, [2 x i8] c"ab" }} }}, ptr %k
  store {{ i64, i64 }} {{ i64 1, i64 2 }}, ptr %s
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  %h = call i64 @{FLOW_LOOKUP}(ptr %k)
  %c = icmp eq i64 %h, 0
  br i1 %c, label %none, label %some
some:
  %p = call ptr asm "", "=r,0"(i64 %h)
  %old = load {{ i64, i64 }}, ptr %p
  %a = extractvalue {{ i64, i64 }} %old, 1
  %new = insertvalue {{ i64, i64 }} %old, i64 %a, 0
  store {{ i64, i64 }} %new, ptr %p
  %x = atomicrmw add ptr %p, i64 1 monotonic
  br label %none
none:
  ret i32 2"""))
    assert object_map_specs(str(built)) == (("f", 1, 4),)


@pytest.mark.parametrize("setup,operand", [
    ("  %k = alloca { i32, i16 }", "%k"),
    ("  %k = alloca { i32, i8 }", "%k"),
    ("  %k = alloca ptr", "%k"),
    ("  %k = alloca double", "%k"),
    ("  %k = alloca { i64, i32, i32 }", "%k"),
    ("  %k = alloca i32", "%k"),
    ("  %a = alloca [2 x i64]\n  %k = getelementptr i64, ptr %a, i64 1",
     "%k"),
    ("  %k = call ptr asm \"\", \"=r,0\"(i64 %data)", "%k"),
    ("", "%ctx"), ("", "null"),
], ids=["padding", "padding-of-3", "pointer", "float", "larger", "smaller",
        "part-of-an-array", "packet", "context", "null"])
def test_struct_operand_is_a_variable_of_the_declared_size(
        tmp_path, setup, operand):
    refused(tmp_path, flow(
        setup + f"\n  %h = call i64 @{FLOW_LOOKUP}(ptr {operand})\n"
        "  ret i32 2"
    ), "MBPF313", "'f'", line=f"@{FLOW_LOOKUP}")


@pytest.mark.parametrize("change", [
    "  %b = insertvalue { i64, i64 } %n, i64 %data, 1\n"
    "  store { i64, i64 } %b, ptr %p",
    "  %x = atomicrmw add ptr %p, i64 %data monotonic",
    "  %q = getelementptr i8, ptr %s, i64 8\n  store i32 %data32, ptr %q",
], ids=["struct-in-map", "added", "part-of-local-struct"])
def test_addresses_do_not_reach_a_struct(tmp_path, change):
    refused(tmp_path, flow(f"""\
  %k = alloca {{ i32, i32 }}
  %s = alloca {{ i64, i64 }}
  store {{ i32, i32 }} {{ i32 1, i32 2 }}, ptr %k
  %n = insertvalue {{ i64, i64 }} undef, i64 1, 0
  %h = call i64 @{FLOW_LOOKUP}(ptr %k)
  %p = call ptr asm "", "=r,0"(i64 %h)
{change}
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  ret i32 2"""), "MBPF316", "kernel address", line=change.splitlines()[-1])


def flows_after(tmp_path, body, *, extra="", request=None):
    """What the program leaves in the struct map, as {key: value} bytes."""
    text = module(BOUNDS + body, declarations=FLOW + DECLARATIONS,
                  extra=extra)
    _, built = accepted(tmp_path, text, request)
    machine = Machine(built)
    machine.run(bytes(range(64)))
    return {
        key: bytes(machine.values[at]) for key, at in machine.maps["f"].items()
    }


def words(*numbers):
    return b"".join(n.to_bytes(4, "little") for n in numbers)


def test_struct_in_a_loop_with_values_that_need_defining(tmp_path):
    # Unrolled, so LLVM knows the divisor and the shift count of each round:
    # 0 and 32 in the first one.
    got = flows_after(tmp_path, f"""\
  %k = alloca {{ i32, i32 }}
  %s = alloca {{ i64, i64 }}
  %s1 = getelementptr i8, ptr %s, i64 8
  %k1 = getelementptr i8, ptr %k, i64 4
  %t = call i64 @__mojobpf_ktime_get_ns_v1()
  %n = trunc i64 %t to i32
  br label %loop
loop:
  %i = phi i32 [ 0, %start ], [ %next, %loop ]
  %q = udiv exact i32 %n, %i
  %c = sub i32 32, %i
  %h = lshr i32 %n, %c
  %w = zext i32 %q to i64
  %m = urem i64 %t, %w
  store i32 %i, ptr %k
  store i32 %h, ptr %k1
  store i64 %w, ptr %s
  store i64 %m, ptr %s1
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  %next = add nuw nsw i32 %i, 1
  %more = icmp ult i32 %next, 3
  br i1 %more, label %loop, label %done
done:
  ret i32 2""")
    expected = {}
    for i in range(3):
        quotient = KTIME // i if i else 0
        rest = KTIME % quotient if quotient else KTIME
        expected[words(i, KTIME >> (32 - i) % 32)] = (
            quotient.to_bytes(8, "little") + rest.to_bytes(8, "little")
        )
    assert got == expected


@pytest.mark.parametrize("operation,expected", [
    ("udiv", lambda x: KTIME // x if x else 0),
    ("urem", lambda x: KTIME % x if x else KTIME),
])
def test_struct_field_and_amount_with_a_divisor_from_the_round_before(
        tmp_path, operation, expected):
    # LLVM takes "-1 / %i" as nonzero, because %i may not be zero there. It
    # is zero in the first round, so the second divides by zero.
    got = flows_after(tmp_path, f"""\
  %k = alloca {{ i32, i32 }}
  %k2 = alloca {{ i32, i32 }}
  %s = alloca {{ i64, i64 }}
  %s1 = getelementptr i8, ptr %s, i64 8
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  br label %loop
loop:
  %i = phi i64 [ 0, %start ], [ %next, %after ]
  %x = phi i64 [ 1, %start ], [ %y, %after ]
  %v = {operation} i64 %n, %x
  %y = udiv i64 -1, %i
  store i64 %i, ptr %k
  store i64 %v, ptr %s
  store i64 1, ptr %s1
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  store i64 %i, ptr %k2
  %h = call i64 @{FLOW_LOOKUP}(ptr %k2)
  %none = icmp eq i64 %h, 0
  br i1 %none, label %after, label %found
found:
  %p = call ptr asm "", "=r,0"(i64 %h)
  %p1 = getelementptr i8, ptr %p, i64 8
  %old = atomicrmw add ptr %p1, i64 %v monotonic
  br label %after
after:
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 4
  br i1 %more, label %loop, label %done
done:
  ret i32 2""")
    assert got == {
        words(i, 0): b"".join(
            n.to_bytes(8, "little") for n in (expected(x), 1 + expected(x))
        ) for i, x in enumerate([1, 0, M64, M64 // 2])
    }


def test_struct_filled_by_a_function_that_is_not_inlined(tmp_path):
    # It fills one field on some paths only; the other bytes are zeros.
    got = flows_after(tmp_path, f"""\
  %k = alloca {{ i32, i32 }}
  %s = alloca {{ i64, i64 }}
  call void @fill(ptr %k, i32 7)
  call void @fill(ptr %s, i32 3)
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  ret i32 2""", extra="""\
define internal void @fill(ptr noalias writeonly %to, i32 %n) #1 {
  %c = icmp ugt i32 %n, 5
  br i1 %c, label %yes, label %no
yes:
  store i32 %n, ptr %to
  ret void
no:
  %q = getelementptr inbounds i8, ptr %to, i64 4
  store i32 %n, ptr %q
  ret void
}
attributes #1 = { noinline }""", request=spec(subprograms=True))
    assert got == {words(7, 0): words(0, 3, 0, 0)}


FILL = "store { i64, i64 } { i64 -1, i64 -1 }, ptr"


def test_copies_of_structs_share_the_stack(tmp_path):
    # 30 pairs of 24 bytes. What a copy leaves unset is zero, and not what
    # the copy before it had in the same place.
    symbol = FLOW_UPDATE + "0"
    body = "".join(f"""\
  %k{i} = alloca {{ i32, i32 }}
  %s{i} = alloca {{ i64, i64 }}
""" for i in range(30)) + "".join(f"""\
  {FILL if i % 2 else "store i64 9, ptr"} %s{i}
  store i32 {i}, ptr %k{i}
  %u{i} = call i64 @{symbol}(ptr %k{i}, ptr %s{i}, i64 0)
""" for i in range(30)) + "  ret i32 2"
    _, built = accepted(tmp_path, module(
        body, declarations=FLOW.replace(FLOW_UPDATE, symbol)
    ))
    machine = Machine(built, forget_operands=True)
    machine.run(bytes(64))
    assert {
        key: bytes(machine.values[at]) for key, at in machine.maps["f"].items()
    } == {
        words(i, 0): b"\xff" * 16 if i % 2 else words(9, 0, 0, 0)
        for i in range(30)
    }


# The second operation in each round may not get the place of %s.
IN_A_LOOP = f"""\
  store i64 3, ptr %k3
  br label %loop
loop:
  %i = phi i64 [ 0, %start ], [ %next, %loop ]
BODY  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  {FILL} %s3
  %v = call i64 @{FLOW_UPDATE}(ptr %k3, ptr %s3, i64 0)
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 3
  br i1 %more, label %loop, label %done
done:
  ret i32 2"""


@pytest.mark.parametrize("body,expected", [
    (f"""\
  store i64 1, ptr %k
  store i64 5, ptr %s
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  %v = call i64 @{FLOW_UPDATE}(ptr %k2, ptr %s2, i64 0)
  %old = load i64, ptr %s
  store i64 %old, ptr %s3
  %w = call i64 @{FLOW_UPDATE}(ptr %k3, ptr %s3, i64 0)
  ret i32 2""", {words(1, 0): words(5, 0, 0, 0),
                 words(0, 0): words(5, 0, 0, 0)}),
    (f"""\
  store i64 1, ptr %k
  store i64 5, ptr %s
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  %v = call i64 @{FLOW_UPDATE}(ptr %k2, ptr %s2, i64 0)
  %w = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  ret i32 2""", {words(1, 0): words(5, 0, 0, 0),
                 words(0, 0): b"\xff" * 16}),
    (f"""\
  store i64 1, ptr %k
  store i64 5, ptr %s
  %v = call i64 @{FLOW_UPDATE}(ptr %k2, ptr %s2, i64 0)
  br label %next
next:
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  ret i32 2""", {words(1, 0): words(5, 0, 0, 0),
                 words(0, 0): b"\xff" * 16}),
    (IN_A_LOOP.replace("BODY", """\
  %q = getelementptr i32, ptr %s, i64 %i
  store i32 7, ptr %q
"""), {words(0, 0): words(7, 7, 7, 0), words(3, 0): b"\xff" * 16}),
    (IN_A_LOOP.replace("BODY", """\
  %old = load i64, ptr %s
  %new = add i64 %old, 1
  store i64 %new, ptr %s
"""), {words(0, 0): words(3, 0, 0, 0), words(3, 0): b"\xff" * 16}),
], ids=["read-later", "used-twice", "set-in-another-block", "one-per-round",
        "counted-in-each-round"])
def test_a_struct_that_is_needed_later_keeps_its_place(
        tmp_path, body, expected):
    assert flows_after(tmp_path, f"""\
  %k = alloca {{ i32, i32 }}
  %k2 = alloca {{ i32, i32 }}
  %k3 = alloca {{ i32, i32 }}
  %s = alloca {{ i64, i64 }}
  %s2 = alloca {{ i64, i64 }}
  %s3 = alloca {{ i64, i64 }}
  {FILL} %s2
""" + body) == expected


def test_what_a_struct_or_an_atomic_add_gets_is_frozen(tmp_path):
    # Each field by itself: in the struct, in one it is copied from, and in a
    # function that is not inlined. The text is the only witness: all values
    # of an accepted program are defined, so a missing freeze changes nothing
    # that can be observed until another rule of the lowering fails too.
    text = module(BOUNDS + f"""\
  %k = alloca {{ i32, i32 }}
  %s = alloca {{ i64, i64 }}
  %from = alloca [2 x i64]
  %a = sub i64 %end, %data
  %b = sub i32 %end32, %data32
  %i = and i64 %a, 1
  %q = getelementptr i64, ptr %from, i64 %i
  store i64 %a, ptr %q
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %s, ptr align 8 %from,
      i64 16, i1 false)
  store i32 %b, ptr %k
  call void @fill(ptr %k, i32 %b)
  %h = call i64 @{FLOW_LOOKUP}(ptr %k)
  %none = icmp eq i64 %h, 0
  br i1 %none, label %done, label %found
found:
  %p = call ptr asm "", "=r,0"(i64 %h)
  %c = mul i64 %a, 5
  %old = atomicrmw add ptr %p, i64 %c monotonic
  br label %done
done:
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, i64 0)
  ret i32 2""", declarations=FLOW, extra="""\
define internal void @fill(ptr %to, i32 %n) #1 {
  %m = mul i32 %n, 3
  %q = getelementptr i8, ptr %to, i64 4
  store i32 %m, ptr %q
  ret void
}
attributes #1 = { noinline }""")
    accepted(tmp_path, text, spec(subprograms=True))
    lowered = (tmp_path / "out.ll").read_text().splitlines()
    frozen = {
        line.split(" = ")[0].strip() for line in lowered if "= freeze " in line
    }
    stored = [
        line.split(",")[0].split()[-1] for line in lowered
        if line.lstrip().startswith("store ")
    ] + [
        line.split(" monotonic")[0].split()[-1] for line in lowered
        if " = atomicrmw " in line
    ]
    assert len(stored) == 4 and set(stored) <= frozen, lowered


def test_flags_are_never_an_address(tmp_path):
    text = flow(f"""\
  %k = alloca {{ i32, i32 }}
  %s = alloca {{ i64, i64 }}
  %u = call i64 @{FLOW_UPDATE}(ptr %k, ptr %s, ptr %k)
  ret i32 2""").replace("(ptr, ptr, i64)", "(ptr, ptr, ptr)")
    refused(tmp_path, text, "MBPF313", "'f'", line=f"@{FLOW_UPDATE}")


def test_atomic_add_to_a_local_variable(tmp_path):
    refused(tmp_path, flow("""\
  %s = alloca { i64, i64 }
  %p = getelementptr i8, ptr %s, i64 8
  %x = atomicrmw add ptr %p, i64 1 monotonic
  ret i32 2"""), "MBPF322", "local variable", line="atomicrmw")


# --- a lookup whose result is not checked --------------------------------------

@pytest.mark.parametrize("body,warned", [
    # Used at once, after a change of its form, and through a choice.
    ("%v = load i64, ptr %p\n ret i32 0", True),
    ("%q = getelementptr i8, ptr %p, i64 4\n store i32 1, ptr %q\n ret i32 0",
     True),
    ("%o = atomicrmw add ptr %p, i64 1 monotonic\n ret i32 0", True),
    # Not used.
    ("ret i32 0", False),
    # Compared as a number, as a pointer, and together with another number.
    ("""%c = icmp eq i64 %h, 0
  br i1 %c, label %out, label %in
in:
  %v = load i64, ptr %p
  ret i32 1
out:
  ret i32 0""", False),
    ("""%c = icmp ne ptr %p, null
  br i1 %c, label %in, label %out
in:
  %v = load i64, ptr %p
  ret i32 1
out:
  ret i32 0""", False),
    ("""%n = call i64 @__mojobpf_ktime_get_ns_v1()
  %both = or i64 %h, %n
  %c = icmp eq i64 %both, 0
  br i1 %c, label %out, label %in
in:
  %v = load i64, ptr %p
  ret i32 1
out:
  ret i32 0""", False),
    # Checked behind a choice between two lookups.
    (f"""%n = call i64 @__mojobpf_ktime_get_ns_v1()
  %odd = trunc i64 %n to i1
  br i1 %odd, label %again, label %both
again:
  %h2 = call i64 @{LOOKUP}(i64 2)
  br label %both
both:
  %x = phi i64 [ %h, %start ], [ %h2, %again ]
  %c = icmp eq i64 %x, 0
  br i1 %c, label %out, label %in
in:
  %r = call ptr asm "", "=r,0"(i64 %x)
  %v = load i64, ptr %r
  ret i32 1
out:
  ret i32 0""", False),
])
def test_warning_for_a_lookup_without_a_check(tmp_path, body, warned):
    text = module(f"""\
  %h = call i64 @{LOOKUP}(i64 1)
  %p = call ptr asm "", "=r,0"(i64 %h)
  {body}""")
    result, report, _ = lower(tmp_path, text)
    assert result.returncode == 0, result.stderr
    found = report["warnings"]
    assert [item["code"] for item in found] == ["MBPF340"] * warned
    if warned:
        assert "map 'm'" in found[0]["explanation"]
        assert found[0]["location"].startswith("line ")


def test_warning_for_a_field_read_through_a_lookup_without_a_check(tmp_path):
    result, report, _ = lower(tmp_path, module(f"""\
  %h = call i64 @{LOOKUP}(i64 1)
  %p = call ptr asm "", "=r,0"(i64 %h)
  %pid = call i32 @{READ_PID}(ptr %p)
  ret i32 %pid""", declarations=FIELDS))
    assert result.returncode == 0, result.stderr
    assert [item["code"] for item in report["warnings"]] == ["MBPF340"]


# --- fields that the loader finds ---------------------------------------------

READ_PID = "__mojobpf_core_read_task_pid_v1"
HAS_SCX = "__mojobpf_core_exists_task_scx_v1"
FIELDS = DECLARATIONS + f"""
declare i32 @{READ_PID}(ptr)
declare i32 @{HAS_SCX}()
"""


def test_fields_of_the_kernel_become_relocations(tmp_path):
    # The second read is in a branch of its own.
    _, built = accepted(tmp_path, module(f"""\
  %h = call i64 @{LOOKUP}(i64 1)
  %none = icmp eq i64 %h, 0
  br i1 %none, label %out, label %found
out:
  ret i32 1
found:
  %p = call ptr asm "", "=r,0"(i64 %h)
  %pid = call i32 @{READ_PID}(ptr %p)
  %scx = call i32 @{HAS_SCX}()
  %has = icmp ne i32 %scx, 0
  br i1 %has, label %yes, label %no
yes:
  %again = call i32 @{READ_PID}(ptr %p)
  %sum = add i32 %again, %pid
  ret i32 %sum
no:
  ret i32 %pid""", declarations=FIELDS), runs=False)
    found = read_relocations(built.read_bytes())["relocations"]
    assert [(r["type"], r["kind_name"], r["member"]) for r in found] == [
        ("task_struct", "FIELD_BYTE_OFFSET", "pid"),
        ("task_struct", "FIELD_EXISTS", "scx"),
        ("task_struct", "FIELD_BYTE_OFFSET", "pid"),
    ]


@pytest.mark.parametrize("pointer", ["%ctx", "%cell", "%q"])
def test_a_relocated_read_needs_a_map_value(tmp_path, pointer):
    refused(tmp_path, module(f"""\
  %cell = alloca i64
  store i64 0, ptr %cell
  %h = call i64 @{LOOKUP}(i64 1)
  %p = call ptr asm "", "=r,0"(i64 %h)
  %q = getelementptr i8, ptr %p, i64 8
  %pid = call i32 @{READ_PID}(ptr {pointer})
  ret i32 %pid""", declarations=FIELDS), "MBPF314", "map value")


@pytest.mark.parametrize("call", [
    f"%v = call i64 @{READ_PID}(ptr %p)",
    f"%v = call i32 @{READ_PID}(i64 %h)",
    f"%v = call i32 @{READ_PID}(ptr %p, ptr %p)",
    f"%v = call i32 @{HAS_SCX}(i32 0)",
])
def test_a_relocation_call_with_wrong_operands(tmp_path, call):
    name = READ_PID if READ_PID in call else HAS_SCX
    types = call.split("(", 1)[1].rstrip(")")
    types = ", ".join(t.split()[0] for t in types.split(", "))
    declared = call.split()[3]
    refused(tmp_path, module(f"""\
  %h = call i64 @{LOOKUP}(i64 1)
  %p = call ptr asm "", "=r,0"(i64 %h)
  {call}
  ret i32 0""", declarations=DECLARATIONS + f"declare {declared} @{name}({types})\n"),
        "MBPF313", "wrong operands")


@pytest.mark.parametrize("old, new, extra, word", [
    ("@entry(ptr %ctx)", "@other(ptr %ctx)", "", "does not export"),
    ("@entry(ptr %ctx)", "@entry(ptr %ctx, i64 %more)", "",
     "one context pointer"),
    ("define dso_local i32 @entry", "define dso_local i64 @entry", "",
     "one context pointer"),
    ("", "", "define dso_local i32 @also(ptr %ctx) {\n  ret i32 2\n}\n",
     "also exports"),
], ids=["missing", "arguments", "result", "second"])
def test_the_entry_of_the_manifest(tmp_path, old, new, extra, word):
    text = module("  ret i32 2", extra=extra)
    if old:
        assert text.count(old) == 1
        text = text.replace(old, new)
    if "i64 @entry" in text:
        text = text.replace("ret i32 2", "ret i64 2")
    refused(tmp_path, text, "MBPF302", word)


# --- random calculations -----------------------------------------------------

def signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


def divided(a, b, n):
    """The signed quotient, rounded toward zero, and the rest."""
    a, b = signed(a, n), signed(b, n)
    quotient = abs(a) // abs(b) if b else 0
    if (a < 0) != (b < 0):
        quotient = -quotient
    return quotient, a - quotient * b


# What each operation gives for numbers of n bits, before the result is cut
# to n bits. A shift uses the low bits of its count, x / 0 is 0 and x % 0 is x.
BINARY = {
    "sdiv": lambda a, b, n: divided(a, b, n)[0],
    "srem": lambda a, b, n: divided(a, b, n)[1],
    "add": lambda a, b, n: a + b,
    "sub": lambda a, b, n: a - b,
    "mul": lambda a, b, n: a * b,
    "udiv": lambda a, b, n: a // b if b else 0,
    "urem": lambda a, b, n: a % b if b else a,
    "and": lambda a, b, n: a & b,
    "or": lambda a, b, n: a | b,
    "xor": lambda a, b, n: a ^ b,
    "shl": lambda a, b, n: a << b % n,
    "lshr": lambda a, b, n: a >> b % n,
    "ashr": lambda a, b, n: signed(a, n) >> b % n,
}
COMPARISONS = {
    "eq": lambda a, b: a == b, "ne": lambda a, b: a != b,
    "lt": lambda a, b: a < b, "le": lambda a, b: a <= b,
    "gt": lambda a, b: a > b, "ge": lambda a, b: a >= b,
}
FUNCTIONS = {
    "umin": lambda a, b, n: min(a, b),
    "umax": lambda a, b, n: max(a, b),
    "smin": lambda a, b, n: min(signed(a, n), signed(b, n)),
    "smax": lambda a, b, n: max(signed(a, n), signed(b, n)),
    "uadd.sat": lambda a, b, n: min(a + b, (1 << n) - 1),
    "usub.sat": lambda a, b, n: max(a - b, 0),
    "fshl": lambda a, b, n: (a << n | a) << b % n >> n,
    "fshr": lambda a, b, n: (a << n | a) >> b % n,
    "abs": lambda a, b, n: abs(signed(a, n)),
    "ctlz": lambda a, b, n: n - a.bit_length(),
    "cttz": lambda a, b, n: (a & -a).bit_length() - 1 if a else n,
    "ctpop": lambda a, b, n: a.bit_count(),
    "bswap": lambda a, b, n: int.from_bytes(a.to_bytes(n // 8, "little")),
    "bitreverse": lambda a, b, n: int(f"{a:0{n}b}"[::-1], 2),
}
ONE_OPERAND = ("ctpop", "bswap", "bitreverse")
WITH_FLAG = ("abs", "ctlz", "cttz")


def random_calculation(rng, length):
    """IR that computes %v from the numbers %a and %b, and the same in Python.

    The second result maps a and b to the expected %v.
    """
    lines, steps = [], []
    names = {8: [], 16: [], 32: [], 64: ["%a", "%b"]}

    def operand(n):
        """A name or a constant, and how to find its value."""
        if names[n] and rng.random() < 0.8:
            name = rng.choice(names[n][-6:])
            return name, lambda known: known[name]
        number = rng.choice((0, 1, 7, -1, 1 << n - 1, rng.getrandbits(n)))
        number &= (1 << n) - 1
        return str(number), lambda known: number

    def emit(n, text, value):
        name = f"%x{len(lines)}"
        lines.append(f"  {name} = {text}")
        steps.append((name, lambda known: value(known) & (1 << n) - 1))
        names[n].append(name)

    def cast(n, source, m):
        name, x = source, lambda known: known[source]
        kind = "trunc" if m > n else rng.choice(("zext", "sext"))
        emit(n, f"{kind} i{m} {name} to i{n}",
             (lambda known: signed(x(known), m)) if kind == "sext" else x)

    for n in (8, 16, 32):
        cast(n, rng.choice(("%a", "%b")), 64)
    while len(lines) < length:
        n = rng.choice((8, 16, 32, 64))
        (a, x), (b, y) = operand(n), operand(n)
        form = rng.choice(("binary", "binary", "function", "compare", "cast"))
        if form == "binary":
            name = rng.choice(list(BINARY))
            # A constant count of the width or more is refused.
            if "sh" in name and not b.startswith("%"):
                b, y = "3", lambda known: 3
            emit(n, f"{name} i{n} {a}, {b}",
                 lambda known, f=BINARY[name], x=x, y=y, n=n:
                 f(x(known), y(known), n))
        elif form == "function":
            name = rng.choice(list(FUNCTIONS))
            if name == "bswap" and n == 8:
                continue
            arguments = f"i{n} {a}" + (
                "" if name in ONE_OPERAND else ", i1 false"
                if name in WITH_FLAG else f", i{n} {a}, i{n} {b}"
                if name in ("fshl", "fshr") else f", i{n} {b}")
            emit(n, f"call i{n} @llvm.{name}.i{n}({arguments})",
                 lambda known, f=FUNCTIONS[name], x=x, y=y, n=n:
                 f(x(known), y(known), n))
        elif form == "compare":
            name = rng.choice(list(COMPARISONS))
            sign = "" if name in ("eq", "ne") else rng.choice("su")
            test = f"%c{len(lines)}"
            lines.append(f"  {test} = icmp {sign}{name} i{n} {a}, {b}")
            steps.append((test, lambda known, f=COMPARISONS[name], x=x, y=y,
                          n=n, sign=sign: f(*(
                              signed(z(known), n) if sign == "s" else z(known)
                              for z in (x, y)))))
            (c, p), (d, q) = operand(n), operand(n)
            emit(n, f"select i1 {test}, i{n} {c}, i{n} {d}",
                 lambda known, test=test, p=p, q=q:
                 p(known) if known[test] else q(known))
        else:
            m = rng.choice([m for m in names if m != n])
            cast(n, rng.choice(names[m]), m)
    # Every number that was computed counts in the result.
    total, everything = "0", [(x, n) for n in names for x in names[n]]
    for i, (name, n) in enumerate(everything):
        if n < 64:
            lines.append(f"  %w{i} = zext i{n} {name} to i64")
        lines += [f"  %p{i} = mul i64 {total}, 31",
                  f"  %t{i} = add i64 %p{i}, {name if n == 64 else f'%w{i}'}"]
        total = f"%t{i}"
    lines.append(f"  %v = add i64 {total}, 0")

    def expected(a, b):
        known, digest = {"%a": a, "%b": b}, 0
        for name, value in steps:
            known[name] = value(known)
        for name, _ in everything:
            digest = digest * 31 + known[name]
        return digest & (1 << 64) - 1

    return "\n".join(lines), expected


@pytest.mark.parametrize("n", [8, 16, 32, 64])
@pytest.mark.parametrize("divisor", [None, 1, 3, -1, -3, 8, -8, "lowest"])
def test_signed_division(tmp_path, n, divisor):
    lowest = -1 << n - 1
    y = lowest if divisor == "lowest" else divisor
    by = "%y" if y is None else y
    cut = "" if n == 64 else f"""\
  %q1 = zext i{n} %q to i64
  %m1 = zext i{n} %m to i64
"""
    q, r = ("%q", "%m") if n == 64 else ("%q1", "%m1")
    _, built = accepted(tmp_path, module(BOUNDS + f"""\
  %limit = add i64 %data, 16
  %short = icmp ugt i64 %limit, %end
  br i1 %short, label %out, label %in
out:
  ret i32 1
in:
  %p = call ptr asm "", "=r,0"(i64 %data)
  %x = load i{n}, ptr %p, align 1
  %p1 = getelementptr i8, ptr %p, i64 8
  %y = load i{n}, ptr %p1, align 1
  %q = sdiv i{n} %x, {by}
  %m = srem i{n} %x, {by}
  %back = mul i{n} %q, {by}
  %rest = sub i{n} %x, %back
  %same = icmp eq i{n} %rest, %m
{cut}  %s = mul i64 {q}, 1000003
  %t = add i64 %s, {r}
  %v = select i1 %same, i64 %t, i64 -1
""" + STORE))
    machine = Machine(built)
    numbers = [0, 1, 2, 3, 7, 8, 100, lowest, lowest + 1, -lowest - 1,
               -100, -8, -7, -3, -2, -1]
    for a in numbers:
        for b in numbers if y is None else [y]:
            machine.run(b"".join(
                (i & M64).to_bytes(8, "little") for i in (a, b)))
            quotient, rest = (
                i & (1 << n) - 1 for i in divided(a & (1 << n) - 1, b & (1 << n) - 1, n))
            assert machine.read_map("m")[1] == (
                quotient * 1000003 + rest) & M64, (a, b)


@pytest.mark.parametrize("program_type,section,known", [
    ("xdp", "xdp", True), ("socket", "socket", False),
])
def test_the_length_of_a_packet_is_not_negative(
        tmp_path, program_type, section, known):
    # Mojo's "length // 40", "length % 16" and "length < 16": the kernel has
    # to see that no lower limit is missing. In other programs these two
    # fields of the context are ordinary numbers.
    text = module(BOUNDS + """\
  %length = sub i64 %end, %data
  %q = sdiv i64 %length, 40
  %back = mul i64 %q, 40
  %even = icmp eq i64 %back, %length
  %signs = xor i64 %length, 40
  %sign = ashr i64 %signs, 63
  %less = select i1 %even, i64 0, i64 %sign
  %floor = add i64 %q, %less
  %last = srem i64 %length, 16
  %under = icmp slt i64 %length, 0
  %more = select i1 %under, i64 16, i64 0
  %rest = add i64 %last, %more
  %sum = add i64 %floor, %rest
  %short = icmp slt i64 %length, 16
  %v = select i1 %short, i64 %length, i64 %sum
""" + STORE)
    result, _, output = lower(
        tmp_path, text, spec(program_type=program_type, section=section))
    assert result.returncode == 0, result.stderr
    lowered = output.read_text()
    assert ("ashr" in lowered or "icmp slt" in lowered) is not known, lowered
    assert ("udiv i64 %length, 40" in lowered) is known, lowered
    assert ("and i64 %length, 15" in lowered) is known, lowered


@pytest.mark.parametrize("operation,result", [
    ("sdiv i64 5, 0", 0), ("srem i64 5, 0", 5), ("srem i64 -5, 0", -5),
    ("sdiv i64 -7, 2", -3), ("srem i64 -7, 2", -1),
])
def test_signed_division_of_constants(tmp_path, operation, result):
    # The branch would take any way if the result were undefined.
    _, built = accepted(tmp_path, module(f"""\
  %number = {operation}
  %same = icmp eq i64 %number, {result}
  br i1 %same, label %yes, label %no
yes:
  br label %out
no:
  br label %out
out:
  %v = phi i64 [ 1, %yes ], [ 2, %no ]
""" + STORE))
    machine = Machine(built)
    machine.run(bytes(64))
    assert machine.read_map("m")[1] == 1


@pytest.mark.parametrize("operation,kept", [
    ("sdiv i64 %wide, 10", r"udiv i64 %\S+, 10"),
    ("srem i64 %wide, 10", r"urem i64 %\S+, 10"),
    ("srem i64 %wide, 4", r"and i64 %\S+, 3"),
    ("sdiv i64 %wide, 8", r"lshr i64 %\S+, 3"),
])
def test_signed_division_of_a_number_that_is_not_negative(
        tmp_path, operation, kept):
    _, built = accepted(tmp_path, module(f"""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %cut = trunc i64 %n to i32
  %wide = zext i32 %cut to i64
  %v = {operation}""" + STORE))
    lowered = (tmp_path / "out.ll").read_text()
    assert re.search(kept, lowered)
    assert "select" not in lowered and "icmp slt" not in lowered
    assert Machine(built).run() == 2


@pytest.mark.parametrize("seed", range(16))
def test_random_calculations(tmp_path, seed):
    rng = random.Random(seed)
    text, expected = random_calculation(rng, 60)
    _, built = accepted(tmp_path, module(BOUNDS + """\
  %limit = add i64 %data, 16
  %short = icmp ugt i64 %limit, %end
  br i1 %short, label %out, label %in
out:
  ret i32 1
in:
  %p = call ptr asm "", "=r,0"(i64 %data)
  %a = load i64, ptr %p, align 1
  %q = getelementptr i8, ptr %p, i64 8
  %b = load i64, ptr %q, align 1
""" + text + STORE))
    machine = Machine(built)
    limits = [0, 1, *(1 << n - 1 for n in (8, 16, 32, 64))]
    limits += [x - 1 for x in limits[2:]] + [(1 << 64) - 1]
    for _ in range(40):
        a, b = (
            rng.choice((rng.choice(limits), rng.getrandbits(64)))
            for _ in "ab"
        )
        assert machine.run(struct.pack("<QQ", a, b)) == 2
        assert machine.read_map("m")[1] == expected(a, b), (
            f"a = {a:#x}, b = {b:#x}\n{text}"
        )


# --- instructions, data and stack -------------------------------------------

@pytest.mark.parametrize("body,code,word", [
    ("  %v = atomicrmw sub ptr %cell, i64 1 seq_cst", "MBPF322", "atomic"),
    ("  %x = atomicrmw add ptr %cell, i16 1 monotonic\n"
     "  %v = zext i16 %x to i64", "MBPF322", "atomic"),
    ("  %v = atomicrmw add ptr %cell, i64 1 monotonic, align 4", "MBPF322",
     "atomic"),
    ("  %v = atomicrmw volatile add ptr %cell, i64 1 monotonic", "MBPF322",
     "volatile"),
    ("  %v = load volatile i64, ptr %cell", "MBPF322", "volatile"),
    ("  fence seq_cst\n  %v = add i64 1, 1", "MBPF322", "atomic"),
    ("  %v = add i64 undef, 1", "MBPF311", "before it is set"),
    ("  %v = shl i64 %n, 64", "MBPF311", "64 bits"),
    ("  %v = add i64 %n, ptrtoint (ptr getelementptr inbounds (i8, "
     "ptr inttoptr (i64 8 to ptr), i64 4) to i64)", "MBPF321", "constant"),
    ("  %w = zext i64 %n to i128\n  %v = trunc i128 %w to i64",
     "MBPF305", "128"),
    ("  %d = uitofp i64 %n to double\n  %v = fptoui double %d to i64",
     "MBPF305", "floating-point"),
    ("  %d = alloca i64, i64 %n\n  store i64 1, ptr %d\n"
     "  %e = getelementptr i64, ptr %d, i64 %n\n  %v = load i64, ptr %e",
     "MBPF310", "compile time"),
    ("  %v = call i64 @llvm.sshl.sat.i64(i64 %n, i64 1)",
     "MBPF304", "llvm.sshl.sat"),
    ("  call void @llvm.trap()\n  %v = add i64 1, 1", "MBPF304",
     "llvm.trap"),
], ids=["atomic-sub", "atomic-16", "atomic-unaligned", "atomic-volatile",
        "volatile", "fence", "undef", "shift", "constant",
        "wide", "float", "variable-array", "intrinsic", "trap"])
def test_instructions(tmp_path, body, code, word):
    refused(tmp_path, module(
        f"  %n = call i64 @__mojobpf_ktime_get_ns_v1()\n"
        f"  %h = call i64 @{LOOKUP}(i64 1)\n"
        '  %cell = call ptr asm "", "=r,0"(i64 %h)\n' + body + STORE
    ), code, word, line=body.splitlines()[0].strip())


def test_a_path_that_does_not_return(tmp_path):
    refused(tmp_path, module(
        "  %v = add i64 1, 1\n  unreachable"
    ), "MBPF304", "instead of returning", line="unreachable")


def test_an_instruction_that_bpf_does_not_have(tmp_path):
    refused(tmp_path, module(
        "  indirectbr ptr blockaddress(@entry, %on), [label %on]\n"
        "on:\n  ret i32 2"
    ), "MBPF321", "'indirectbr'")


INTRINSICS = [
    "umin.iN(iN %x, iN 3)", "umax.iN(iN %x, iN 3)",
    "smin.iN(iN %x, iN 3)", "smax.iN(iN %x, iN 3)",
    "abs.iN(iN %x, i1 false)", "bswap.iN(iN %x)", "bitreverse.iN(iN %x)",
    "ctpop.iN(iN %x)", "ctlz.iN(iN %x, i1 false)", "cttz.iN(iN %x, i1 false)",
    "fshl.iN(iN %x, iN %x, iN 3)", "fshr.iN(iN %x, iN %x, iN 3)",
    "uadd.sat.iN(iN %x, iN 3)", "usub.sat.iN(iN %x, iN 3)",
]


@pytest.mark.parametrize("call,width", [
    (call, width) for call in INTRINSICS for width in (8, 16, 32, 64)
    if (call[:5], width) != ("bswap", 8)  # LLVM has no one-byte swap
])
def test_admitted_intrinsics_become_instructions(tmp_path, call, width):
    kind = f"i{width}"
    narrow = ("  %x = add i64 %n, 0" if width == 64
              else f"  %x = trunc i64 %n to {kind}")
    widen = ("  %v = add i64 %y, 0" if width == 64
             else f"  %v = zext {kind} %y to i64")
    _, built = accepted(tmp_path, module(
        "  %n = call i64 @__mojobpf_ktime_get_ns_v1()\n" + narrow
        + f"\n  %y = call {kind} @llvm.{call.replace('iN', kind)}\n"
        + widen + STORE
    ))
    symbols = checked([llvm_tool("llvm-readelf"), "-s", "-r", built]).stdout
    assert "UND __" not in symbols and "R_BPF_64_32" not in symbols


def test_loop_heads_come_first(tmp_path):
    # In this input, the end of the loop runs on into its head.
    code, stored = results(tmp_path, module(f"""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  br label %head
latch:
  %next = add i64 %i, 1
  br label %head
head:
  %i = phi i64 [ 0, %start ], [ %next, %latch ]
  %sum = phi i64 [ 0, %start ], [ %more, %latch ]
  %more = add i64 %sum, %n
  %last = icmp eq i64 %i, 199
  br i1 %last, label %done, label %body
done:
  %r = call i64 @{UPDATE}(i64 1, i64 %more, i64 0)
  ret i32 2
body:
  %h = call i64 @{LOOKUP}(i64 %i)
  %found = icmp ne i64 %h, 0
  br i1 %found, label %hit, label %latch
hit:
  %u = call i64 @{UPDATE}(i64 2, i64 %sum, i64 0)
  br label %latch"""))
    assert (code, stored) == (2, {1: 200 * KTIME})


# --- operations that LLVM leaves undefined for some operands -------------

M64 = (1 << 64) - 1
# Four rounds, which are unrolled: LLVM then knows %i in each of them.
ROUNDS = f"""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  br label %round
round:
  %i = phi i64 [ 0, %start ], [ %next, %round ]
  %i32 = trunc i64 %i to i32
%BODY
  %r = call i64 @{UPDATE}(i64 %i, i64 %v, i64 0)
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 4
  br i1 %more, label %round, label %done
done:
  ret i32 2"""


@pytest.mark.parametrize("body,expected", [
    ("  %v = udiv i64 %n, %i", lambda i: KTIME // i if i else 0),
    ("  %v = urem i64 %n, %i", lambda i: KTIME % i if i else KTIME),
    ("  %d = sub i64 3, %i\n  %v = udiv i64 %n, %d",
     lambda i: KTIME // (3 - i) if i < 3 else 0),
    ("  %n32 = trunc i64 %n to i32\n  %q = udiv i32 %n32, %i32\n"
     "  %v = zext i32 %q to i64", lambda i: KTIME // i if i else 0),
    ("  %n8 = trunc i64 %n to i8\n  %i8 = trunc i64 %i to i8\n"
     "  %q = urem i8 %n8, %i8\n  %v = zext i8 %q to i64",
     lambda i: (KTIME & 255) % i if i else KTIME & 255),
    ("  %v = udiv exact i64 7, %i", lambda i: 7 // i if i else 0),
    ("  %v = call i64 @llvm.ctlz.i64(i64 %i, i1 true)",
     lambda i: 64 - i.bit_length()),
    ("  %x = add i64 %i, -9223372036854775808\n"
     "  %v = call i64 @llvm.abs.i64(i64 %x, i1 true)",
     lambda i: (1 << 63) - i),
    ("  %c = shl i64 %i, 5\n  %v = shl i64 3, %c",
     lambda i: 3 << (i * 32 % 64) & M64),
    ("  %v = add nuw nsw i64 %i, -2", lambda i: i - 2 & M64),
    ("  %v = sub nuw i64 1, %i", lambda i: 1 - i & M64),
    ("  %v = mul nsw nuw i64 %i, 9223372036854775807",
     lambda i: i * (M64 >> 1) & M64),
    ("  %v = shl nuw nsw i64 -1, %i", lambda i: M64 << i & M64),
    ("  %v = lshr exact i64 %i, 1", lambda i: i >> 1),
    ("  %v = or disjoint i64 %i, 1", lambda i: i | 1),
    ("  %x = sub i32 %i32, 2\n  %v = zext nneg i32 %x to i64",
     lambda i: i - 2 & 0xFFFFFFFF),
    ("  %x = trunc nuw i64 %i to i1\n  %v = zext i1 %x to i64",
     lambda i: i & 1),
    ("  %x = sub i64 %i, 2\n  %c = icmp samesign ult i64 %x, 1\n"
     "  %v = zext i1 %c to i64", lambda i: int(i == 2)),
    ("  %v = call range(i64 0, 2) i64 @llvm.umax.i64(i64 %i, i64 1)",
     lambda i: max(i, 1)),
    ("  %c = icmp ult i64 %i, 2\n  call void @llvm.assume(i1 %c)\n"
     "  %w = zext i1 %c to i64\n  %v = add i64 %w, %i",
     lambda i: i + (i < 2)),
], ids=["udiv", "urem", "reversed", "udiv-32", "urem-8", "udiv-exact",
        "ctlz", "abs", "shift", "add-nuw", "sub-nuw", "mul-nsw", "shl-nuw",
        "lshr-exact", "or-disjoint", "zext-nneg", "trunc-nuw",
        "icmp-samesign", "call-range", "assume"])
def test_every_round_has_the_result_of_bpf(tmp_path, body, expected):
    assert results(tmp_path, module(ROUNDS.replace("%BODY", body))) == (
        2, {i: expected(i) for i in range(4)})


@pytest.mark.parametrize("body,expected", [
    ("  %v = udiv i64 %n, %x\n  %y = udiv i64 -1, %i",
     lambda x: KTIME // x if x else 0),
    ("  %v = urem i64 %n, %x\n  %y = udiv i64 -1, %i",
     lambda x: KTIME % x if x else KTIME),
], ids=["quotient", "remainder"])
def test_a_divisor_from_the_round_before(tmp_path, body, expected):
    # LLVM takes "-1 / %i" as nonzero, because %i may not be zero there.
    rounds = ROUNDS.replace("%BODY", body).replace(
        "  %i32 =", "  %x = phi i64 [ 1, %start ], [ %y, %round ]\n  %i32 =")
    xs = [1, 0, M64, M64 // 2]
    assert results(tmp_path, module(rounds)) == (
        2, {i: expected(x) for i, x in enumerate(xs)})


@pytest.mark.parametrize("sink", [
    f"  %r = call i64 @{UPDATE}(i64 1, i64 %v, i64 0)",
    f"  %r = call i64 @{UPDATE}(i64 %v, i64 1, i64 0)",
    f"""\
  %h = call i64 @{LOOKUP}(i64 1)
  %none = icmp eq i64 %h, 0
  br i1 %none, label %b, label %found
found:
  %p = call ptr asm "", "=r,0"(i64 %h)
  %old = atomicrmw add ptr %p, i64 %v monotonic
  br label %b""",
], ids=["value", "key", "amount"])
def test_a_divisor_that_unrolling_makes_zero(tmp_path, sink):
    # Shows that the divisor has its guard. The next test shows what happens
    # to the result without one.
    body = f"""\
  br label %a
a:
  %i = phi i64 [ 0, %start ], [ %next, %b ]
  %x = phi i64 [ 0, %start ], [ 8, %b ]
  %v = urem i64 1, %x
{sink}
  br label %b
b:
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 2
  br i1 %more, label %a, label %done
done:
  ret i32 2"""
    if "label %found" in sink:
        body = body.replace("  br label %b\n  br label %b\nb:",
                            "  br label %b\nb:")
        # accepted() has put the key 1 into the map; results() has not.
        assert results(tmp_path, module(body)) == (2, {})
    else:
        assert results(tmp_path, module(body)) == (2, {1: 1})


@pytest.mark.parametrize("bits", [8, 16, 32, 64])
@pytest.mark.parametrize("shift", ["shl", "lshr", "ashr"])
def test_a_shift_count_that_the_lowering_computes(tmp_path, bits, shift):
    # Both numbers are constants, so their quotient becomes one: width + 1.
    # BPF then shifts by 1.
    number = KTIME & ((1 << bits) - 1)
    wide = "" if bits == 64 else f"  %v = zext i{bits} %s to i64"
    name = "v" if bits == 64 else "s"
    start = "" if bits == 64 else f"  %x = trunc i64 %n to i{bits}\n"
    source = "n" if bits == 64 else "x"
    signed = number - (1 << bits) if number >> (bits - 1) else number
    expected = {"shl": number << 1, "lshr": number >> 1,
                "ashr": signed >> 1}[shift] & ((1 << bits) - 1)
    assert results(tmp_path, module(
        "  %n = call i64 @__mojobpf_ktime_get_ns_v1()\n" + start
        + f"  %q = sdiv i{bits} {bits + 1}, 1\n"
        + f"  %{name} = {shift} i{bits} %{source}, %q\n" + wide + STORE
    )) == (2, {1: expected})


def test_a_block_that_shifts_before_its_count_is_defined(tmp_path):
    # LLVM takes "100 % (%i & 3)" as less than 3; BPF gives 100 for 0.
    rounds = ROUNDS.replace("%round ]", "%use ]").replace(
        "%BODY", "  br label %inner\nuse:\n  %v = shl i64 1, %x")
    assert results(tmp_path, module(rounds + """
inner:
  %d = and i64 %i, 3
  %x = urem i64 100, %d
  br label %use""")) == (2, {0: 1 << (100 & 63), 1: 1, 2: 1, 3: 2})


def test_a_block_that_divides_before_its_divisor_is_defined(tmp_path):
    # In the text only: %outer runs after %inner.
    assert results(tmp_path, module("""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %zero = and i64 %n, 0
  br label %inner
outer:
  %v = udiv i64 %n, %d""" + STORE + """
inner:
  %d = udiv i64 -1, %zero
  br label %outer""")) == (2, {1: 0})


def test_a_false_disjoint_or_is_no_difference(tmp_path):
    refused(tmp_path, value(
        "  %n = sub i64 0, %data\n  %v = or disjoint i64 %end, %n"
    ), "MBPF316", "kernel address")


@pytest.mark.parametrize("operation,expected", [
    ("udiv", 0), ("urem", KTIME)])
def test_a_literal_zero_as_the_divisor(tmp_path, operation, expected):
    assert results(tmp_path, module(
        "  %n = call i64 @__mojobpf_ktime_get_ns_v1()\n"
        f"  %v = {operation} i64 %n, 0" + STORE)) == (2, {1: expected})


def test_a_quotient_returned_by_the_program(tmp_path):
    code, _ = results(tmp_path, module("""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %n32 = trunc i64 %n to i32
  br label %round
round:
  %i = phi i32 [ 3, %start ], [ %next, %round ]
  %q = udiv i32 %n32, %i
  %next = sub i32 %i, 1
  %last = icmp eq i32 %i, 0
  br i1 %last, label %done, label %round
done:
  ret i32 %q"""))
    assert code == 0


def test_bits_of_a_loaded_flag_that_a_bool_does_not_have(tmp_path):
    assert results(tmp_path, module(f"""\
  %h = call i64 @{LOOKUP}(i64 1)
  %cell = alloca i8
  store i8 6, ptr %cell
  %at = ptrtoint ptr %cell to i64
  %p = call ptr asm "", "=r,0"(i64 %at)
  %b = load i1, ptr %p
  %v = zext i1 %b to i64""" + STORE)) == (2, {1: 0})


def test_a_copy_onto_itself(tmp_path):
    # An overlapping copy moves the bytes as they were before it.
    assert results(tmp_path, module("""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %cell = alloca [24 x i8], align 8
  store i64 %n, ptr %cell
  %second = getelementptr i8, ptr %cell, i64 8
  store i64 5, ptr %second
  %third = getelementptr i8, ptr %cell, i64 16
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %second, ptr align 8 %cell, \
i64 16, i1 false)
  %v = load i64, ptr %third""".replace("\\\n", "") + STORE)) == (2, {1: 5})


def test_shift_of_a_width_that_bpf_does_not_have(tmp_path):
    text = """\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %x = trunc i64 %n to i24
  %y = lshr i24 %x, COUNT
  %v = zext i24 %y to i64""" + STORE
    assert results(tmp_path, module(text.replace("COUNT", "3"))) == (
        2, {1: (KTIME & 0xFFFFFF) >> 3})
    refused(tmp_path, module(text.replace("COUNT", "%x")), "MBPF311",
            "24-bit", line="lshr i24")


@pytest.mark.parametrize("cases", [3, 40])
def test_switches_need_no_tables(tmp_path, cases):
    arms = "\n".join(f"    i64 {i}, label %case{i}" for i in range(cases))
    blocks = "\n".join(
        f"case{i}:\n  br label %done" for i in range(cases))
    values = ", ".join(f"[ {i * i + 5}, %case{i} ]" for i in range(cases))
    _, built = accepted(tmp_path, module(
        "  %n = call i64 @__mojobpf_ktime_get_ns_v1()\n"
        f"  switch i64 %n, label %done [\n{arms}\n  ]\n{blocks}\ndone:\n"
        f"  %v = phi i64 [ 0, %start ], {values}" + STORE
    ))
    assert "rodata" not in checked(
        [llvm_tool("llvm-readelf"), "-S", built]).stdout


def test_one_lane_vectors_are_scalars(tmp_path):
    accepted(tmp_path, module("""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %a = bitcast i64 %n to <1 x i64>
  %b = add <1 x i64> %a, splat (i64 1)
  %slot = alloca <1 x i64>
  store <1 x i64> %b, ptr %slot
  %c = load <1 x i64>, ptr %slot
  %v = extractelement <1 x i64> %c, i64 0""" + STORE))
    refused(tmp_path, module("""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %a = bitcast i64 %n to <2 x i32>
  %b = extractelement <2 x i32> %a, i64 0
  %v = zext i32 %b to i64""" + STORE), "MBPF305", "vector")


@pytest.mark.parametrize("extra", [
    '@table = internal constant [2 x i64] [i64 3, i64 4]',
    'module asm "nop"\n@table = internal constant [2 x i64] zeroinitializer',
    '@table = external global [2 x i64]',
], ids=["constant", "assembly", "external"])
def test_module_data(tmp_path, extra):
    refused(tmp_path, module(
        "  %n = call i64 @__mojobpf_ktime_get_ns_v1()\n  %i = and i64 %n, 1\n"
        "  %p = getelementptr [2 x i64], ptr @table, i64 0, i64 %i\n"
        "  %v = load i64, ptr %p" + STORE, extra=extra), "MBPF309")


@pytest.mark.parametrize("test,index", [
    ("sge i64 %x, 1", "%x"), ("sgt i64 %x, 0", "%x"),
    ("sle i64 1, %x", "%x"),
])
def test_lower_limit_of_one_stays_signed(tmp_path, test, index):
    # As an unsigned comparison llc would make it "x != 0", from which Linux
    # 6.6 learns no lower limit for "cells[i - 1]".
    text = module(f"""
  %t = call i64 @__mojobpf_ktime_get_ns_v1()
  %x = udiv i64 %t, 40
  %c = icmp {test}
  br i1 %c, label %in, label %out
in:
  %v = sub i64 {index}, 1{STORE}
out:
  ret i32 1""")
    _, built = accepted(tmp_path, text)
    machine = Machine(built)
    assert machine.run(bytes(64)) == 2
    assert machine.read_map("m") == {1: KTIME // 40 - 1}
    assert signed_comparisons(machine)


@pytest.mark.parametrize("operation,limit", [
    ("urem i64 %t, 10", "and i64 %x, 15"),
    ("urem i64 %t, 3", "and i64 %x, 3"),
    ("udiv i64 %t, 4611686018427387904", "and i64 %x, 7"),
    ("urem i64 %t, 10", "call i64 @llvm.umin.i64(i64 %x, i64 15)"),
    ("urem i16 %s, 10", "and i16 %x, 15"),
], ids=["remainder", "small-remainder", "quotient", "minimum", "16-bits"])
def test_limit_after_a_division_stays(tmp_path, operation, limit):
    # llc sees that the limit changes nothing and drops it. Older kernels know
    # nothing about the result of a division and need it.
    text = module(f"""
  %t = call i64 @__mojobpf_ktime_get_ns_v1()
  %s = trunc i64 %t to i16
  %x = {operation}
  %n = {limit}
  %i = {"zext i16 %n to i64" if "i16" in limit else "add i64 %n, 0"}
  %a = alloca [16 x i8], align 8
  store [16 x i8] zeroinitializer, ptr %a
  %p = getelementptr i8, ptr %a, i64 %i
  store i8 7, ptr %p
  %b = load i8, ptr %p
  %v = zext i8 %b to i64{STORE}""")
    _, built = accepted(tmp_path, text)
    machine = Machine(built)
    kinds = [op for op, _, _, _ in machine.code]
    assert 0x57 in kinds or 0x54 in kinds or any(
        op & 7 in (5, 6) and op >> 4 not in (0, 8, 9) for op in kinds
    )
    assert machine.run(bytes(64)) == 2


@pytest.mark.parametrize("start,first", [
    (f"sub i64 %t, {KTIME - 6}", 6),
    # LLVM knows that this and the counter together stay below 10.
    ("urem i64 %t, 7", KTIME % 7),
], ids=["number", "remainder"])
@pytest.mark.parametrize("limit", ["%c = icmp ult i64 %x, 10",
                                   "%c = icmp ult i64 %x, 16",
                                   "%c = icmp slt i64 %x, 10",
                                   "%n = and i64 %x, 15"])
def test_limit_after_a_division_stays_in_a_short_loop(
    tmp_path, limit, start, first
):
    # The passes that unroll the loop know as much as llc does. The number is
    # first + i in each round.
    check = "icmp" in limit
    index = "%x" if check else "%n"
    text = module(f"""
  %a = alloca [16 x i8], align 8
  store [16 x i8] zeroinitializer, ptr %a
  %t = call i64 @__mojobpf_ktime_get_ns_v1()
  %s = {start}
  br label %loop
loop:
  %i = phi i64 [ 0, %start ], [ %next, %after ]
  %y = add i64 %s, %i
  %x = urem i64 %y, 10
  {limit}
  br i1 {"%c" if check else "true"}, label %count, label %after
count:
  %p = getelementptr i8, ptr %a, i64 {index}
  %old = load i8, ptr %p
  %new = add i8 %old, 1
  store i8 %new, ptr %p
  br label %after
after:
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 4
  br i1 %more, label %loop, label %done
done:
  %q = getelementptr i8, ptr %a, i64 {first}
  %w = load i32, ptr %q, align 1
  %v = zext i32 %w to i64{STORE}""")
    _, built = accepted(tmp_path, text)
    machine = Machine(built)
    assert machine.run(bytes(64)) == 2
    assert machine.read_map("m") == {1: 0x01010101}
    lowered = (tmp_path / "out.ll").read_text()
    assert "phi" not in lowered, "the loop is not unrolled"
    assert len(re.findall("icmp .*, (9|10|16)|and i64 .*, 15", lowered)) == 4


REMAINDERS, MORE = 5, 5


def test_remainders_do_not_keep_a_loop_from_being_unrolled(tmp_path):
    # The loop is almost as large as the largest that is unrolled.
    last = REMAINDERS + MORE
    steps = "".join(f"""
  %a{n} = add i64 %t, %sum{n}
  %b{n} = trunc i64 %a{n} to i32
  %x{n} = urem i32 %b{n}, {2 * n + 7}
  %y{n} = zext i32 %x{n} to i64
  %sum{n + 1} = add i64 %sum{n}, %y{n}""" for n in range(REMAINDERS))
    steps += "".join(f"""
  %z{n} = lshr i64 %sum{n}, 3
  %sum{n + 1} = xor i64 %sum{n}, %z{n}""" for n in range(REMAINDERS, last))
    text = module(f"""
  %t = call i64 @__mojobpf_ktime_get_ns_v1()
  br label %loop
loop:
  %i = phi i64 [ 0, %start ], [ %next, %loop ]
  %sum0 = phi i64 [ 0, %start ], [ %sum{last}, %loop ]{steps}
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 4
  br i1 %more, label %loop, label %done
done:
  %v = add i64 %sum{last}, 0{STORE}""")
    _, built = accepted(tmp_path, text)
    machine = Machine(built)
    total = 0
    for _ in range(4):
        for n in range(REMAINDERS):
            total += (KTIME + total & 0xFFFFFFFF) % (2 * n + 7)
        for n in range(REMAINDERS, last):
            total ^= total >> 3
    assert machine.run(bytes(64)) == 2
    assert machine.read_map("m") == {1: total}
    back = [op for op, _, offset, _ in machine.code
            if op & 7 in (5, 6) and op != 0x85 and offset < 0]
    assert back == [], "the loop is not unrolled"


def test_divided_counter_of_an_unrolled_loop_is_a_constant(tmp_path):
    text = module(f"""
  %t = call i64 @__mojobpf_ktime_get_ns_v1()
  br label %loop
loop:
  %i = phi i64 [ 0, %start ], [ %next, %loop ]
  %n = phi i64 [ %t, %start ], [ %v, %loop ]
  %half = udiv i64 %i, 2
  %v = add i64 %n, %half
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 4
  br i1 %more, label %loop, label %done
done:{STORE}""")
    _, built = accepted(tmp_path, text)
    machine = Machine(built)
    assert machine.run(bytes(64)) == 2
    assert machine.read_map("m") == {1: KTIME + 2}
    assert not [op for op, _, _, _ in machine.code if op in (0x37, 0x77)]


def test_input_that_fills_whole_pages(tmp_path):
    # LLVM maps such a file into memory, where no zero byte follows it.
    text = module(f"""
  %v = call i64 @__mojobpf_ktime_get_ns_v1(){STORE}""") + "\n;"
    text += "x" * (8 * 4096 - len(text) - 1) + "\n"
    assert len(text.encode()) == 8 * 4096
    accepted(tmp_path, text)


def test_address_is_computed_after_the_check_of_its_index(tmp_path):
    # Mojo computes both addresses first. The kernel refuses to add a number
    # without bounds to an address, also if nothing uses the sum.
    text = module(f"""
  %t = call i64 @__mojobpf_ktime_get_ns_v1()
  %h = call i64 @{LOOKUP}(i64 1)
  %none = icmp eq i64 %h, 0
  br i1 %none, label %out, label %found
found:
  %p = call ptr asm "", "=r,0"(i64 %h)
  %x = lshr i64 %t, 4
  %a = getelementptr i8, ptr %p, i64 %x
  %b = getelementptr i8, ptr %a, i64 1
  %c = icmp slt i64 %x, 8
  br i1 %c, label %one, label %next
one:
  store i8 1, ptr %a
  br label %next
next:
  %d = icmp slt i64 %x, 7
  br i1 %d, label %two, label %out
two:
  store i8 1, ptr %b
  br label %out
out:
  ret i32 2""")
    result, _, output = lower(tmp_path, text)
    assert result.returncode == 0, result.stderr
    before, after = output.read_text().split("br i1 %c", 1)
    assert "i64 %x\n" not in before
    assert after.count("i64 %x\n") == 2


def test_an_index_is_checked_next_to_the_branch(tmp_path):
    # Between an early check and its branch the index may move to the stack
    # and back. Some kernels then do not connect it with the check.
    accepted(tmp_path, module(f"""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %m = add i64 %n, -60
  %low = icmp sge i64 %m, 0
  %high = icmp slt i64 %m, 16
  %inside = and i1 %low, %high
  %other = icmp eq i64 %n, 7
  br i1 %other, label %seven, label %test
seven:
  %d = call i64 @{DELETE}(i64 1)
  br label %test
test:
  br i1 %inside, label %in, label %out
in:
  %u = call i64 @{UPDATE}(i64 %m, i64 1, i64 0)
  ret i32 2
out:
  ret i32 1"""))
    lowered = (tmp_path / "out.ll").read_text()
    block = lowered[lowered.index("\ntest:"):lowered.index("\nin:")]
    assert block.count("icmp") >= 1 and " %n, 7" not in block, lowered
    assert lowered.count("icmp") == block.count("icmp") + 1, lowered


@pytest.mark.parametrize("base,moves", [
    ('%p = call ptr asm "", "=r,0"(i64 %h)', True),
    ("%p = inttoptr i64 %h to ptr", True),
    ("""%g = call ptr asm "", "=r,0"(i64 %h)
  %f = getelementptr i8, ptr %g, i64 8
  %p = select i1 %which, ptr %f, ptr %local""", True),
    ("""%k = select i1 %which, i64 %h, i64 %h2
  %p = call ptr asm "", "=r,0"(i64 %k)""", True),
    ("%p = getelementptr i8, ptr %local, i64 0", True),
    ('%p = call ptr asm "", "=r,0"(i64 %data)', False),
    ("%p = inttoptr i64 %data to ptr", False),
    ("""%g = call ptr asm "", "=r,0"(i64 %data)
  %p = getelementptr i8, ptr %g, i64 14""", False),
    ("""%g = call ptr asm "", "=r,0"(i64 %data)
  %p = select i1 %which, ptr %g, ptr %local""", False),
], ids=["map", "map-cast", "map-or-local", "one-of-two-lookups", "local",
        "packet", "packet-cast", "packet-field", "packet-or-local"])
def test_a_packet_address_is_computed_once(tmp_path, base, moves):
    # The check of a packet address gives its range only to copies of it. The
    # kernel does not know that the same sum, made again, is the same address.
    text = module(BOUNDS + f"""
  %local = alloca [64 x i8], align 8
  store [64 x i8] zeroinitializer, ptr %local
  %t = call i64 @__mojobpf_ktime_get_ns_v1()
  %which = icmp ugt i64 %t, 5
  %h = call i64 @{LOOKUP}(i64 1)
  %h2 = call i64 @{LOOKUP}(i64 2)
  %x = and i64 %t, 31
  %no1 = icmp eq i64 %h, 0
  %no2 = icmp eq i64 %h2, 0
  %no = or i1 %no1, %no2
  br i1 %no, label %out, label %found
found:
  {base}
  %a = getelementptr i8, ptr %p, i64 %x
  %int = ptrtoint ptr %a to i64
  %after = add i64 %int, 4
  %c = icmp ugt i64 %after, %end
  br i1 %c, label %out, label %good
good:
  %b = load i8, ptr %a
  %v = zext i8 %b to i64{STORE}
out:
  ret i32 1""")
    result, _, output = lower(tmp_path, text)
    assert result.returncode == 0, result.stderr
    sums = [bool(re.search(r"getelementptr i8, ptr %\w+, i64 %", part))
            for part in output.read_text().split("br i1 %c", 1)]
    assert sums == [True, moves]


# %n is a negative number, and more rounds than are unrolled count how often
# the comparison holds.
COUNTED = """
  %t = call i64 @__mojobpf_ktime_get_ns_v1()
  %n = sub i64 5, %t
  %n32 = trunc i64 %n to i32
  MINIMUM
  br label %loop
loop:
  %i = phi i64 [ 0, %start ], [ %next, %loop ]
  %count = phi i64 [ 0, %start ], [ %v, %loop ]
  %c = icmp COMPARISON
  %one = zext i1 %c to i64
  %v = add i64 %count, %one
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 60
  br i1 %more, label %loop, label %done
done:"""


@pytest.mark.parametrize("minimum,comparison,holds", [
    ("%m = call i64 @llvm.smin.i64(i64 %n, i64 8)", "ule i64 %m, 8", False),
    ("%m = call i64 @llvm.smax.i64(i64 %n, i64 0)", "ult i64 %m, 5", True),
    ("%s = call i32 @llvm.smin.i32(i32 %n32, i32 1)\n"
     "  %m = zext i32 %s to i64", "sgt i64 %m, 5", True),
    # The maximum is not negative, but one of its operands is.
    ("%m = call i64 @llvm.smax.i64(i64 %n, i64 0)", "sgt i64 %m, 100", False),
    ("%m = call i64 @llvm.umin.i64(i64 %n, i64 8)", "slt i64 %m, 8", False),
], ids=["minimum", "maximum", "signed-after-zext", "maximum-with-zero",
        "unsigned-minimum"])
def test_minimum_compared_in_a_loop(tmp_path, minimum, comparison, holds):
    # llc 22.1.8 splits "min(a, b) <= x" in a loop into "a <= x || b <= x",
    # also where a signed minimum is compared as an unsigned number or after
    # a zero extension. Both are wrong for a negative number.
    text = module(COUNTED.replace("MINIMUM", minimum)
                  .replace("COMPARISON", comparison) + STORE)
    _, built = accepted(tmp_path, text)
    machine = Machine(built)
    assert machine.run(bytes(64)) == 2
    assert machine.read_map("m") == {1: 60 if holds else 0}


def signed_comparisons(machine):
    return [
        at for at, (op, _, _, _) in enumerate(machine.code)
        if op & 7 in (5, 6) and op >> 4 in (6, 7, 12, 13)
    ]


@pytest.mark.parametrize("number,known", [
    ("%x = udiv i64 %t, 40", True),
    ("%x = udiv i64 %t, 40\n  %y = add i64 %x, 1", True),
    ("%x = lshr i64 %t, 1", True), ("%x = urem i64 %t, 100", True),
    ("%s = trunc i64 %t to i32\n  %x = zext i32 %s to i64", True),
    ("%s = trunc i64 %t to i32\n  %d = udiv i32 %s, 40\n"
     "  %x = zext i32 %d to i64", True),
    ("%d = udiv i64 %t, 40\n"
     "  %x = call i64 @llvm.smin.i64(i64 %d, i64 1000)", True),
    ("%n = sub i64 5, %t\n"
     "  %x = call i64 @llvm.smax.i64(i64 %n, i64 0)", None),
    ("%x = sub i64 5, %t", False), ("%x = ashr i64 %t, 3", False),
])
@pytest.mark.parametrize("use", ["branch", "select", "loop"])
def test_signed_comparison_of_numbers_that_are_not_negative(
        tmp_path, number, known, use):
    # After a division the kernel knows no bounds. A signed comparison then
    # gives it only the upper one, and it refuses the index.
    x = "%y" if "%y" in number else "%x"
    text = "\n  %t = call i64 @__mojobpf_ktime_get_ns_v1()\n  " + number
    if use == "branch":
        text += f"""
  %c = icmp slt i64 {x}, 16
  br i1 %c, label %in, label %end
in:
  br label %end
end:
  %v = phi i64 [ {x}, %in ], [ 77, %start ]"""
    elif use == "select":
        text += f"""
  %c = icmp slt i64 {x}, 16
  %v = select i1 %c, i64 {x}, i64 77"""
    else:
        text += f"""
  br label %loop
loop:
  %i = phi i64 [ 0, %start ], [ %next, %loop ]
  %v = phi i64 [ 77, %start ], [ %w, %loop ]
  %a = lshr i64 {x}, %i
  %c = icmp slt i64 {x}, 16
  %w = select i1 %c, i64 {x}, i64 %v
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 60
  br i1 %more, label %loop, label %done
done:"""
    _, built = accepted(tmp_path, module(text + STORE))
    machine = Machine(built)
    assert machine.run(bytes(64)) == 2
    n = KTIME
    expected = {
        "udiv i64 %t, 40": n // 40, "lshr": n >> 1, "urem": n % 100,
        "zext i32 %s": n, "udiv i32": n // 40, "smin": 1000,
        "sub i64 5, %t": 5 - n, "smax": 0, "ashr": n >> 3,
    }
    value = next(v for k, v in reversed(expected.items()) if k in number)
    assert machine.read_map("m") == {
        1: (value if value < 16 else 77) & (1 << 64) - 1
    }
    if known is not None:
        assert bool(signed_comparisons(machine)) is not known


@pytest.mark.parametrize("count,width", [
    (8, 8), (4, 16), (2, 32), (16, 8), (4, 64),
])
@pytest.mark.parametrize("place", ["one", "either"])
def test_variable_index_into_a_local_array(tmp_path, count, width, place):
    # Such an offset cannot overlap the bits of an aligned address. An "or"
    # would do as the addition, but the kernel refuses it on an address.
    choice = "icmp eq i64 %c, 0" if place == "either" else "icmp eq i64 0, 0"
    text = module(BOUNDS + f"""\
  %a = alloca [{count} x i{width}], align 8
  %b = alloca [{count} x i{width}], align 8
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %c = and i64 %n, {count - 1}
  %which = {choice}
  %q = select i1 %which, ptr %a, ptr %b
  %p = getelementptr [{count} x i{width}], ptr %q, i64 0, i64 %c
  store i{width} 7, ptr %p
  %d = xor i64 %c, 1
  %p2 = getelementptr [{count} x i{width}], ptr %q, i64 0, i64 %d
  store i{width} 5, ptr %p2
  %x = load i8, ptr %p
  %v = zext i8 %x to i64""" + STORE)
    assert results(tmp_path, text) == (2, {1: 7})


@pytest.mark.parametrize("address", [
    # SROA makes this of "j = 3; if c: j = 5" and of "5 if c else 3".
    "  %p = select i1 %c, ptr %a5, ptr %a3",
    "  br i1 %c, label %one, label %two\n"
    "one:\n  br label %two\n"
    "two:\n  %p = phi ptr [ %a3, %start ], [ %a5, %one ]",
    "  %q = select i1 %c, ptr %a4, ptr %a2\n"
    "  %p = getelementptr i8, ptr %q, i64 1",
    "  %q = select i1 %c, ptr %a5, ptr %a\n"
    "  %p = select i1 %d, ptr %q, ptr %a3",
    "  %q = select i1 %c, ptr %a4, ptr %b\n"
    "  %p = getelementptr i8, ptr %q, i64 1",
    # A pointer that moves through the array.
    "  br label %loop\n"
    "loop:\n  %p = phi ptr [ %a, %start ], [ %next, %loop ]\n"
    "  %i = phi i64 [ 0, %start ], [ %j, %loop ]\n"
    "  %next = getelementptr i8, ptr %p, i64 1\n  %j = add i64 %i, 1\n"
    "  store i8 2, ptr %p\n"
    "  %more = icmp ult i64 %i, %five\n"
    "  br i1 %more, label %loop, label %done\n"
    "done:",
], ids=["select", "phi", "element-of-choice", "two-choices", "two-arrays",
        "moving"])
def test_address_chosen_inside_a_local_array(tmp_path, address):
    text = module(BOUNDS + """\
  %a = alloca [8 x i8], align 8
  %b = alloca [8 x i8], align 8
  store [8 x i8] zeroinitializer, ptr %a
  store [8 x i8] zeroinitializer, ptr %b
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %five = and i64 %n, 5
  %c = icmp ugt i64 %n, 7
  %d = icmp ugt i64 %n, 9
  %whole = getelementptr i8, ptr %a, i64 %five
  store i8 0, ptr %whole
  %whole2 = getelementptr i8, ptr %b, i64 %five
  store i8 0, ptr %whole2
  %a2 = getelementptr i8, ptr %a, i64 2
  %a3 = getelementptr i8, ptr %a, i64 3
  %a4 = getelementptr i8, ptr %a, i64 4
  %a5 = getelementptr i8, ptr %a, i64 5
""" + address + """
  %old = load i8, ptr %p
  %new = add i8 %old, 7
  store i8 %new, ptr %p
  %x5 = load i8, ptr %a5
  %x3 = load i8, ptr %a3
  %w5 = zext i8 %x5 to i64
  %w3 = zext i8 %x3 to i64
  %h = shl i64 %w5, 8
  %v = or i64 %h, %w3""" + STORE)
    assert KTIME & 5 == 5 and KTIME > 9
    code, found = results(tmp_path, text)
    assert (code, found) == (2, {1: 0x902 if "loop" in address else 0x700})


@pytest.mark.parametrize("source", ["variable", "map-value"])
@pytest.mark.parametrize("count,width", [(64, 8), (48, 16), (56, 64)])
def test_a_copy_needs_no_stack_for_its_elements(
        tmp_path, count, width, source):
    # All elements used to be loaded before the first was stored.
    size = count * width // 8
    if source == "variable" and size > 200:
        size, count = 160, 20
    table = f"big.array.4.{size}.1"
    kind = f"[{count} x i{width}]"
    text = module(BOUNDS + f"""\
  %copy = alloca {kind}, align 1
  %x = alloca {kind}, align 1
  store {kind} zeroinitializer, ptr %x, align 1
  %h = call i64 @__mojobpf_map_lookup_v2.{table}(i32 0)
  %none = icmp eq i64 %h, 0
  br i1 %none, label %miss, label %found
miss:
  ret i32 1
found:
  %m = call ptr asm "", "=r,0"(i64 %h)
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %i = and i64 %n, 15
  %from = getelementptr {kind}, ptr FROM, i64 0, i64 %i
  store i{width} 9, ptr %from
  %all = load {kind}, ptr FROM, align 1
  store {kind} %all, ptr %copy, align 1
  %r = call i64 @__mojobpf_map_update_v2.{table}(i32 0, ptr %copy, i64 0)
  ret i32 2""".replace("FROM", "%x" if source == "variable" else "%m"),
        declarations=f"""
declare i64 @__mojobpf_map_lookup_v2.{table}(i32)
declare i64 @__mojobpf_map_update_v2.{table}(i32, ptr, i64)
declare i64 @__mojobpf_ktime_get_ns_v1()""")
    _, built = accepted(tmp_path, text)
    machine = Machine(built)
    assert machine.run(bytes(64)) == 2
    assert machine.read_map("big") == {0: 9 << (KTIME & 15) * width}


@pytest.mark.parametrize("op,left,right,region", [
    (0x07, "stack", None, "stack"), (0x0f, None, "packet", "packet"),
    (0x17, "map value", None, "map value"), (0x1f, "packet end", "packet", None),
    (0xbf, None, "stack", "stack"), (0xbc, None, "stack", None),
    (0x1f, "stack", "packet", None), (0x87, "stack", None, None),
])
def test_arithmetic_on_an_address(op, left, right, region):
    left = Pointer(64, left) if left else 64
    right = Pointer(64, right) if right else 8
    assert arithmetic(op, left, right) == region


@pytest.mark.parametrize("op,left,right", [
    (0x4f, "stack", None), (0x57, "stack", None), (0xa7, "packet", None),
    (0x67, "map value", None), (0x27, "stack", None),
    (0x04, "stack", None), (0x17, "stack", None), (0x1f, None, "packet"),
    (0x0f, "packet", "packet"), (0x07, "packet end", None),
    (0x07, "map", None), (0x07, "lookup", None),
], ids=["or", "and", "xor", "shift", "multiply", "32-bit", "stack-minus",
        "number-minus-address", "sum", "packet-end", "map", "lookup"])
def test_arithmetic_that_the_kernel_refuses(op, left, right):
    left = Pointer(64, left) if left else 64
    right = Pointer(64, right) if right else 8
    with pytest.raises(Fault):
        arithmetic(op, left, right)


@pytest.mark.parametrize("size,fits", [(480, True), (513, False)])
def test_stack_size(tmp_path, size, fits):
    text = module(f"""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %i = and i64 %n, 255
  %a = alloca [{size} x i8], align 1
  %p = getelementptr [{size} x i8], ptr %a, i64 0, i64 %i
  store i8 1, ptr %p
  %b = load i8, ptr %p
  %v = zext i8 %b to i64""" + STORE)
    if fits:
        accepted(tmp_path, text)
    else:
        refused(tmp_path, text, "MBPF310", "513 bytes", line="alloca")


@pytest.mark.parametrize("length,fits", [
    ("i64 128", True), ("i64 129", False), ("i64 %n", False),
])
def test_block_fills_never_become_library_calls(tmp_path, length, fits):
    text = module(f"""\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %i = and i64 %n, 127
  %a = alloca [200 x i8], align 1
  call void @llvm.memset.p0.i64(ptr align 1 %a, i8 7, {length}, i1 false)
  %p = getelementptr [200 x i8], ptr %a, i64 0, i64 %i
  %b = load i8, ptr %p
  %v = zext i8 %b to i64""" + STORE)
    if fits:
        accepted(tmp_path, text)
    else:
        refused(tmp_path, text, "MBPF304", "at once", line="@llvm.memset")


# --- the tool's interface -----------------------------------------------------

@pytest.mark.parametrize("change", [
    {"schema_version": 2}, {"entry": ""}, {"entry": "a b"},
    {"subprograms": "no"}, {"section": None}, {"unknown": 1},
])
def test_specification_is_strict(tmp_path, change):
    result, report, output = lower(
        tmp_path, module("  ret i32 2"), spec(**change)
    )
    assert result.returncode == 2 and "MBPF202" in result.stderr
    assert report is None and not output.exists()


def test_other_input_targets(tmp_path):
    text = module("  ret i32 2").replace("x86_64-unknown", "aarch64-unknown")
    result, report, _ = lower(tmp_path, text)
    assert result.returncode == 4
    assert report["diagnostics"][0]["code"] == "MBPF319"


def test_license_and_section_come_from_the_specification(tmp_path):
    _, built = accepted(
        tmp_path, module("  %v = add i64 1, 1" + STORE),
        spec(kernel_license="Dual MIT/GPL", section="classifier",
             program_type="tc"),
    )
    text = checked([llvm_tool("llvm-readelf"), "-S", "-p", "license",
                    built]).stdout
    assert "Dual MIT/GPL" in text and " classifier " in text
