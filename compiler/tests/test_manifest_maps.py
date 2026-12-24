# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""The general lowering for maps that the manifest declares.

The SDK's handles, slots and ring buffer functions reach the lowering as
assembly with fixed texts and as calls of ``_v1`` symbols. These tests
write that form by hand, run what is accepted in the interpreter, and
check how misuse is refused.
"""

import pytest

from test_general_lowering import (BOUNDS, Machine, accepted, lower, module,
                                   refused, spec)
# The module above makes this one importable.
from bpf_interp import EEXIST, EINVAL, KTIME

HASH, ARRAY, PERCPU_HASH, PERCPU_ARRAY, LRU_HASH = 1, 2, 5, 6, 9
DECLARATIONS = """
declare i64 @__mojobpf_lookup_v1(i64, ptr)
declare i64 @__mojobpf_update_v1(i64, ptr, ptr, i64)
declare i64 @__mojobpf_delete_elem_v1(i64, ptr)
declare i64 @__mojobpf_ringbuf_output_v1(i64, ptr, i64, i64)
declare i64 @__mojobpf_ringbuf_reserve_v1(i64, i64, i64)
declare i64 @__mojobpf_ringbuf_submit_v1(ptr, i64)
declare i64 @__mojobpf_ringbuf_discard_v1(ptr, i64)
declare i64 @__mojobpf_ktime_get_ns_v1()
"""
MAP = '  %m = call i64 asm sideeffect "r0 = mojobpf_map0 ll", "={r0}"()\n'
RING = (
    '  %ring = call i64 asm "r0 = mojobpf_map1 ll", "={r0},~{memory}"()\n'
    '  %b = call i64 asm "", "=r,0,r"(i64 %ring, i64 4096)\n'
)
DONE = "  ret i32 2"
# %n is any number that the verifier cannot know, 0 or 1 in %bit.
NUMBER = """\
  %n = call i64 @__mojobpf_ktime_get_ns_v1()
  %bit = and i64 %n, 1
  %odd = icmp eq i64 %bit, 1
"""


def key(name, number):
    text = r"r0 = r10\0Ar0 += -4\0A*(u32 *)(r0 + 0) = r1"
    return (f'  %{name} = call ptr asm sideeffect "{text}", '
            f'"={{r0}},{{r1}},~{{memory}}"(i32 {number})\n')


def value(name, number=None):
    slot = (f'  %{name} = call ptr asm sideeffect "r0 = r10\\0Ar0 += -16", '
            '"={r0}"()\n')
    return slot if number is None else (
        slot + f"  store i64 {number}, ptr %{name}\n")


def event(name, offset=0):
    return (f'  %{name} = call ptr asm sideeffect '
            f'"r0 = r10\\0Ar0 += -{64 - offset}", "={{r0}},~{{memory}}"()\n')


def update(key_name, value_name, flags="0", result="r"):
    return (f"  %{result} = call i64 @__mojobpf_update_v1(i64 %m, "
            f"ptr %{key_name}, ptr %{value_name}, i64 {flags})\n")


def output(pointer, size=32, flags="0"):
    return (f"  %o = call i64 @__mojobpf_ringbuf_output_v1(i64 %b, "
            f"ptr %{pointer}, i64 {size}, i64 {flags})\n")


def reserve(name="c", size=16):
    """Reserve a record and go to %held, or return from %none."""
    return (f"  %{name} = call i64 @__mojobpf_ringbuf_reserve_v1("
            f"i64 %b, i64 {size}, i64 0)\n"
            f"  %{name}.null = icmp eq i64 %{name}, 0\n"
            f"  br i1 %{name}.null, label %{name}.none, label %{name}.held\n"
            f"{name}.none:\n  ret i32 1\n{name}.held:\n")


def pointer(name="p", record="c"):
    return f'  %{name} = call ptr asm "", "=r,0"(i64 %{record})\n'


def release(how="submit", name="p", flags="0"):
    return (f"  %{how}.{name} = call i64 "
            f"@__mojobpf_ringbuf_{how}_v1(ptr %{name}, i64 {flags})\n")


def declared(name="mojobpf_map0", kind=ARRAY, entries=4, **changes):
    return {"name": name, "type": kind, "key_bytes": 4, "value_bytes": 8,
            "max_entries": entries, **changes}


def ring(name="mojobpf_map1", entries=4096):
    return declared(name, 27, entries, key_bytes=0, value_bytes=0)


BOTH = spec(maps=[declared(), ring()])


def program(body, end=DONE):
    return module(body + end, declarations=DECLARATIONS)


def machine(tmp_path, body, request=BOTH, end=DONE):
    _, built = accepted(tmp_path, program(body, end), request)
    return Machine(built)


def refuse(tmp_path, body, code, *words, request=BOTH, line=None, end=DONE):
    refused(tmp_path, program(body, end), code, *words, request=request,
            line=line)


# --- slots ----------------------------------------------------------------


def test_each_slot_keeps_its_own_content(tmp_path):
    run = machine(
        tmp_path,
        MAP + key("a", 1) + key("b", 2) + value("v", 5) + value("w", 99)
        + update("a", "v") + update("b", "w", result="s"),
    )
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {1: 5, 2: 99}


def test_update_flags_are_for_the_kernel(tmp_path):
    """BPF_NOEXIST fails, BPF_EXIST works, and 8 is no flag."""
    body = (MAP + "".join(
        key(f"k{i}", i) + value(f"v{i}", 7)
        + update(f"k{i}", f"v{i}", flags=flag, result=f"r{i}")
        for i, flag in enumerate(("1", "2", "8")))
        + "  %a = add i64 %r0, %r1\n  %b = add i64 %a, %r2\n"
        "  %code = trunc i64 %b to i32\n")
    run = machine(tmp_path, body, end="  ret i32 %code")
    assert run.run(bytes(64)) == -(EEXIST + EINVAL) & 0xFFFFFFFF
    assert run.nonzero("mojobpf_map0") == {1: 7}


def test_slots_that_many_operations_share(tmp_path):
    run = machine(tmp_path, MAP + "".join(
        key(f"k{i}", i) + value(f"v{i}", 10 + i)
        + update(f"k{i}", f"v{i}", result=f"r{i}") for i in range(4)
    ))
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {i: 10 + i for i in range(4)}


@pytest.mark.parametrize("fill, memory", [
    (event("e"), "%e"),
    (event("unused") + event("e", 8), "%e"),
], ids=["whole", "second-word"])
def test_a_byte_of_a_record_at_a_variable_place(tmp_path, fill, memory):
    """No "or" on an address, which the kernel refuses."""
    run = machine(
        tmp_path,
        RING + NUMBER + fill
        + f"  store i64 0, ptr {memory}\n"
        + "  %place = and i64 %n, 7\n"
        + f"  %at = getelementptr i8, ptr {memory}, i64 %place\n"
        + "  store i8 9, ptr %at\n" + output(memory[1:], 8),
    )
    run.run(bytes(64))
    assert run.rings["mojobpf_map1"] == [
        bytes(9 if i == KTIME & 7 else 0 for i in range(8))
    ]


def test_one_of_two_slots(tmp_path):
    run = machine(
        tmp_path,
        MAP + NUMBER + key("a", 1) + key("b", 2) + value("v", 7)
        + "  %k = select i1 %odd, ptr %a, ptr %b\n" + update("k", "v"),
    )
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {1: 7}


def test_a_value_slot_that_was_never_written(tmp_path):
    # The value went into another slot.
    body = MAP + key("a", 1) + value("w", 5) + value("v") + update("a", "v")
    refuse(tmp_path, body, "MBPF307", "never written", line="%v = call")


def test_a_value_slot_that_one_path_writes(tmp_path):
    run = machine(
        tmp_path, MAP + NUMBER + key("a", 1) + value("v")
        + "  br i1 %odd, label %join, label %set\nset:\n"
        "  store i64 7, ptr %v\n  br label %join\njoin:\n"
        + update("a", "v"))
    run.insert("mojobpf_map0", (1).to_bytes(4, "little"), b"\1" * 8)
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {}


@pytest.mark.parametrize("argument", ["%v", "%q", "%s", "%p"])
def test_a_slot_stays_in_the_entry(tmp_path, argument):
    body = (
        MAP + RING + NUMBER + key("a", 1) + value("v", 5) + reserve()
        + pointer() + "  %q = getelementptr i8, ptr %a, i64 1\n"
        "  %s = select i1 %odd, ptr %a, ptr %v\n"
        f"  %x = call i32 @part(ptr {argument})\n" + release())
    part = """\
}
define internal i32 @part(ptr %z) #1 {
  %y = getelementptr i64, ptr %z, i64 1
  %w = load i64, ptr %y
  store i64 %w, ptr %z
  ret i32 0
"""
    refused(
        tmp_path, program(body, DONE + "\n" + part)
        + "attributes #1 = { noinline }\n",
        "MBPF302", "'part'", "not inlined",
        request=spec(maps=[declared(), ring()], subprograms=True))


def test_a_choice_that_two_paths_reach(tmp_path):
    body = (MAP + NUMBER + key("a", 1) + value("v", 5) + value("w", 6)
            + "  %x = select i1 %odd, ptr %v, ptr %w\n"
            "  %y = select i1 %odd, ptr %x, ptr %v\n"
            "  %z = select i1 %odd, ptr %y, ptr %x\n")
    run = machine(tmp_path, body + update("a", "z"))
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {1: 5}
    # The second way to %x has another offset.
    refuse(
        tmp_path,
        body + "  %q = getelementptr i8, ptr %x, i64 1\n"
        "  %u = select i1 %odd, ptr %x, ptr %q\n" + update("a", "u"),
        "MBPF314", "8 bytes at byte 1",
    )


LOOP = """\
  br label %loop
loop:
  %i = phi i64 [ 0, %start ], [ %next, %loop ]
"""
AGAIN = """\
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 4
  br i1 %more, label %loop, label %out
out:
"""


def test_a_slot_made_in_each_round(tmp_path):
    run = machine(
        tmp_path,
        MAP + LOOP + "  %t = trunc i64 %i to i32\n" + key("a", "%t")
        + value("v", "%next1").replace("  store", "  %next1 = add i64 %i, 1\n"
                                       "  store") + update("a", "v") + AGAIN,
    )
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {0: 1, 1: 2, 2: 3, 3: 4}


@pytest.mark.parametrize("write, stored", [
    # In the first and the third round, all of the slot or one byte of it.
    ("  store i64 7, ptr %v\n", {0: 7, 2: 7}),
    ("  store i8 7, ptr %v\n", {0: 7, 2: 7}),
], ids=["all", "byte"])
def test_a_slot_that_only_some_rounds_write(tmp_path, write, stored):
    run = machine(
        tmp_path,
        MAP + LOOP.replace("%loop ]", "%join ]")
        + "  %t = trunc i64 %i to i32\n" + key("a", "%t") + value("v")
        + "  %low = and i64 %i, 1\n  %skip = icmp eq i64 %low, 1\n"
        "  br i1 %skip, label %join, label %set\nset:\n" + write
        + "  br label %join\njoin:\n" + update("a", "v") + AGAIN,
    )
    for number in range(4):
        run.insert("mojobpf_map0", number.to_bytes(4, "little"), b"\1" * 8)
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == stored


def test_a_slot_that_is_filled_byte_by_byte_in_each_round(tmp_path):
    run = machine(
        tmp_path,
        MAP + LOOP + "  %t = trunc i64 %i to i32\n" + key("a", "%t")
        + value("v") + "  %b = trunc i64 %i to i8\n"
        "  %c = and i64 %i, 3\n"
        "  %q = getelementptr i8, ptr %v, i64 %c\n"
        "  store i8 9, ptr %q\n" + update("a", "v") + AGAIN,
    )
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {
        number: 9 << (8 * number) for number in range(4)}


def test_a_slot_from_the_round_before(tmp_path):
    refuse(
        tmp_path,
        MAP + key("first", 3) + value("v", 7) + LOOP
        + "  %old = phi ptr [ %first, %start ], [ %a, %loop ]\n"
        + "  %t = trunc i64 %i to i32\n" + key("a", "%t")
        + update("old", "v") + AGAIN,
        "MBPF318", "round of a loop", line="%a = call",
    )


@pytest.mark.parametrize("body, words", [
    (value("v", 1) + "  %q = getelementptr i64, ptr %v, i64 1\n"
     "  store i64 2, ptr %q\n", ["write 8 bytes at byte 8", "slot"]),
    (value("v", 1) + "  %q = getelementptr i64, ptr %v, i64 -1\n"
     "  store i64 2, ptr %q\n", ["write outside", "slot"]),
    (key("a", 1) + "  %q = load i64, ptr %a\n",
     ["read 8 bytes at byte 0", "slot of 4 bytes"]),
    (NUMBER + value("v", 1) + "  %q = getelementptr i8, ptr %v, i64 %n\n"
     "  store i8 2, ptr %q\n", ["position in it is not limited"]),
    (key("a", 1) + key("k", 1) + update("k", "a"),
     ["read 8 bytes at byte 0", "slot of 4 bytes"]),
    (event("e", 24) + "  %q = getelementptr i64, ptr %e, i64 1\n"
     "  store i64 2, ptr %q\n", ["at byte 32", "event record of 32 bytes"]),
    (event("e", 28) + "  store i64 2, ptr %e\n", None),
    (RING + event("e") + output("e", 33), ["33 bytes", "event record"]),
    (RING + event("e", 4) + output("e", 32), ["at byte 4"]),
    (RING + "  %x = alloca [2 x i64]\n" + output("x", 24),
     ["24 bytes", "local variable of 16"]),
    (RING + NUMBER + event("e") + output("e", "%n"), ["not limited"]),
], ids=["value-after", "value-before", "key-wide", "value-anywhere",
        "key-as-value", "event-after", "no-such-event-slot", "output-long",
        "output-from-the-middle", "output-of-a-local", "output-any-length"])
def test_access_past_a_slot(tmp_path, body, words):
    if words is None:
        refuse(tmp_path, MAP + body, "MBPF306", "assembly")
    else:
        refuse(tmp_path, MAP + body, "MBPF314", *words)


# --- handles ----------------------------------------------------------------

LOOKUP = "  %f = call i64 @__mojobpf_lookup_v1(i64 {}, ptr %a)\n"


@pytest.mark.parametrize("body, code, word", [
    (LOOKUP.format("7"), "MBPF314", "a map with keys"),
    (NUMBER + LOOKUP.format("%n"), "MBPF314", "a map with keys"),
    (RING + LOOKUP.format("%b"), "MBPF314", "a map with keys"),
    (RING.replace("%b", "%unused") + MAP + event("e")
     + output("e").replace("%b", "%m"), "MBPF314", "a ring buffer"),
    (NUMBER + MAP + "  %x = select i1 %odd, i64 %m, i64 0\n"
     + LOOKUP.format("%x"), "MBPF307", "a map handle is used as"),
    (MAP + value("v") + "  store i64 %m, ptr %v\n", "MBPF307", "handle"),
    (MAP + "  %x = trunc i64 %m to i32\n", "MBPF307", "handle"),
    (MAP + value("v", 1) + update("a", "v", flags="%m"), "MBPF307", "handle"),
], ids=["number", "variable", "ring-as-map", "map-as-ring", "choice",
        "stored", "narrowed", "flags"])
def test_map_operands(tmp_path, body, code, word):
    refuse(tmp_path, key("a", 0) + body, code, word)


def test_an_unknown_function_with_a_handle(tmp_path):
    text = program(MAP + "  %x = call i64 @next_key(i64 %m)\n")
    refused(tmp_path, text.replace(
        "declare", "declare i64 @next_key(i64)\ndeclare", 1),
        "MBPF303", "'next_key'", request=BOTH, line="@next_key(i64 %m)")


def tagged(kind):
    """What each handle of the SDK adds to the address of its map."""
    effect = "sideeffect " if kind in (HASH, LRU_HASH) else ""
    memory = ",~{memory}" if kind in (LRU_HASH, PERCPU_HASH) else ""
    tag = "" if kind == ARRAY else (
        f'  %m = call i64 asm {effect}"", "=r,0{memory}"(i64 %m0)\n')
    return (MAP if kind == ARRAY else MAP.replace("%m ", "%m0 ")) + tag


KINDS = {"array": ARRAY, "percpu_array": PERCPU_ARRAY, "hash": HASH,
         "lru_hash": LRU_HASH, "percpu_hash": PERCPU_HASH}


@pytest.mark.parametrize("source", KINDS)
@pytest.mark.parametrize("manifest", KINDS)
def test_the_handle_must_fit_the_manifest(tmp_path, source, manifest):
    body = tagged(KINDS[source]) + key("a", 0) + value("v", 3) + update(
        "a", "v")
    request = spec(maps=[declared(kind=KINDS[manifest])])
    if source != manifest:
        refuse(tmp_path, body, "MBPF216", f"kind {source},",
               f"as {manifest}", request=request)
        return
    run = machine(tmp_path, body, request)
    assert run.facts["mojobpf_map0"] == (KINDS[manifest], 4, 8, 4)
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {0: 3}


@pytest.mark.parametrize("first", [HASH, PERCPU_ARRAY])
def test_one_address_with_two_kinds(tmp_path, first):
    kinds = [first, HASH + PERCPU_ARRAY - first]
    body = MAP + key("a", 0) + "".join(
        tagged(kind).split("\n", 1)[1].replace("%m ", f"%t{kind} ").replace(
            "%m0", "%m") + update("a", "v", result=f"r{kind}").replace(
                "%m,", f"%t{kind},") for kind in kinds)
    refuse(tmp_path, value("v", 3) + body, "MBPF216", "the source uses a handle",
           request=spec(maps=[declared(kind=first)]))


@pytest.mark.parametrize("sizes", [
    {"value_bytes": 4}, {"value_bytes": 16}, {"key_bytes": 2}])
def test_the_size_of_a_slot_must_fit_the_manifest(tmp_path, sizes):
    refuse(tmp_path, MAP + key("a", 0) + value("v", 3) + update("a", "v"),
           "MBPF216", "UInt32 keys and UInt64 values",
           request=spec(maps=[declared(**sizes)]))


def test_the_ring_size_must_fit_the_manifest(tmp_path):
    body = RING + event("e") + output("e")
    refuse(tmp_path, body, "MBPF216", "size 4096", "declares 8192",
           request=spec(maps=[ring(entries=8192)]))
    refuse(tmp_path, body, "MBPF216", "no ring buffer",
           request=spec(maps=[declared()]))
    untagged = RING.splitlines()[0].replace("%ring", "%b") + "\n"
    refuse(tmp_path, untagged + event("e") + output("e"), "MBPF216",
           "does not say its size")
    refuse(tmp_path, MAP + key("a", 0) + LOOKUP.format("%m"), "MBPF216",
           "no map with keys", request=spec(maps=[ring()]))


def test_names_and_entries_come_from_the_manifest(tmp_path):
    run = machine(
        tmp_path, MAP + RING + key("a", 255) + value("v", 3)
        + update("a", "v") + event("e") + output("e"),
        spec(maps=[declared("counters", entries=256), ring("events")]),
    )
    assert run.facts == {"counters": (ARRAY, 4, 8, 256),
                         "events": (27, 0, 0, 4096)}
    run.run(bytes(64))
    assert run.nonzero("counters") == {255: 3}
    assert run.rings["events"] == [bytes(32)]


def test_a_handle_finds_its_map_by_kind(tmp_path):
    maps = [declared("first", HASH), ring("events"), declared("second"),
            declared("third", PERCPU_ARRAY)]
    for kind, name in ((HASH, "first"), (ARRAY, "second"),
                       (PERCPU_ARRAY, "third")):
        run = machine(tmp_path, tagged(kind) + key("a", 0) + value("v", 3)
                      + update("a", "v"), spec(maps=maps))
        assert run.facts == {name: (kind, 4, 8, 4)}


@pytest.mark.parametrize("body, maps", [
    (MAP + key("a", 0) + LOOKUP.format("%m"),
     [declared("one"), declared("two")]),
    (RING + event("e") + output("e"), [ring("one"), ring("two")]),
], ids=["array", "ring"])
def test_two_maps_of_the_kind_of_a_handle(tmp_path, body, maps):
    refuse(tmp_path, body, "MBPF216", "'one' and 'two'", "which one",
           request=spec(maps=maps))


@pytest.mark.parametrize("maps", [
    [declared(name="a-b")], [declared(name="a" * 16)], [declared(kind=3)],
    [declared(entries=0)], [declared(key_bytes=0)], [ring(entries=4097)],
    [declared(value_bytes=-1)], [declared(more=1)], ["mojobpf_map0"],
], ids=str)
def test_malformed_maps_in_the_specification(tmp_path, maps):
    result, _, _ = lower(tmp_path, program(""), spec(maps=maps))
    assert result.returncode not in (0, 4) and "map" in result.stderr


# --- keys of arrays ---------------------------------------------------------

STORE_KEY = "  store i32 {}, ptr %a\n"
AFTER_A_TEST = "  br i1 %odd, label %next, label %gone\ngone:\n  ret i32 1\nnext:\n"
ONE_PATH = ("  br i1 %odd, label %yes, label %join\nyes:\n" + STORE_KEY
            + "  br label %join\njoin:\n")


@pytest.mark.parametrize("kind", ["array", "percpu_array"])
@pytest.mark.parametrize("setup, number", [
    (key("a", 4), 4),
    (key("a", -1), 4294967295),
    (key("a", 0) + STORE_KEY.format(9), 9),
    (key("a", 9) + AFTER_A_TEST, 9),
    (key("a", 9) + ONE_PATH.replace(STORE_KEY, ""), 9),
], ids=["next", "negative", "stored", "earlier-block", "after-a-join"])
def test_a_constant_key_past_the_last_entry(tmp_path, kind, setup, number):
    for call in (LOOKUP.format("%m"), value("v", 1) + update("a", "v")):
        refuse(
            tmp_path, NUMBER + tagged(KINDS[kind]) + setup + call, "MBPF307",
            f"key {number} ", "'counters'", "4 entries", line="%a)"
            if "lookup" in call else "ptr %a, ptr %v",
            request=spec(maps=[declared("counters", KINDS[kind])]),
        )


def test_a_slot_that_gets_a_valid_key_after_the_wrong_one(tmp_path):
    refuse(tmp_path, MAP + key("a", 9) + LOOKUP.format("%m")
           + STORE_KEY.format(0) + value("v", 1) + update("a", "v"),
           "MBPF307", "key 9 ", line="lookup_v1(i64 %m, ptr %a)")


@pytest.mark.parametrize("setup, kind, entry", [
    (key("a", 3), ARRAY, 3),
    (key("a", 9) + STORE_KEY.format(2), ARRAY, 2),
    (key("a", 9) + ONE_PATH.format(1), ARRAY, 1),
    (key("a", 9), HASH, 9),
    (key("a", 9), LRU_HASH, 9),
], ids=["last", "corrected", "on-one-path", "hash", "lru-hash"])
def test_keys_that_are_or_may_be_there(tmp_path, setup, kind, entry):
    run = machine(
        tmp_path, NUMBER + tagged(kind) + setup + value("v", 7)
        + update("a", "v"), spec(maps=[declared(kind=kind)]),
    )
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {entry: 7}


# --- kernel addresses -------------------------------------------------------


@pytest.mark.parametrize("body", [
    value("v", "%data") + update("a", "v"),
    "  %x = trunc i64 %data to i32\n" + key("k", "%x") + value("v", 1)
    + update("k", "v"),
    LOOKUP.format("%m") + value("v", "%f") + update("a", "v"),
    value("v", 1) + update("a", "v", flags="%data"),
    RING + event("e", 16) + "  store i64 %data, ptr %e\n" + event("e0")
    + output("e0"),
    RING + event("e") + output("e", flags="%data"),
    RING + reserve() + pointer() + "  store i64 %data, ptr %p\n" + release(),
    RING + reserve() + pointer() + "  store i64 %c, ptr %p\n" + release(),
    RING + reserve() + pointer() + release(flags="%data"),
], ids=["value", "key", "found-value", "update-flags", "event",
        "output-flags", "record", "record-itself", "submit-flags"])
def test_addresses_do_not_leave_the_program(tmp_path, body):
    result, report, _ = lower(
        tmp_path, program(BOUNDS + MAP + key("a", 0) + body), BOTH)
    assert result.returncode == 4
    (item,) = report["diagnostics"]
    # A reservation has a rule of its own, which may come first.
    assert item["code"] == "MBPF316" or (
        "store i64 %c" in body and item["code"] == "MBPF314"), item


def test_results_of_updates_are_numbers(tmp_path):
    run = machine(
        tmp_path, MAP + key("a", 0) + value("v", 1) + update("a", "v", "1")
        + key("k", 1) + value("w", "%r") + update("k", "w", result="s"),
    )
    run.run(bytes(64))
    assert run.nonzero("mojobpf_map0") == {1: 2**64 - 17}


# --- reserved records -------------------------------------------------------


def test_a_reserved_record_holds_no_old_bytes(tmp_path):
    run = machine(tmp_path, RING + reserve() + pointer()
                  + "  store i32 7, ptr %p\n" + release())
    assert run.run(bytes(64)) == 2
    assert run.rings["mojobpf_map1"] == [b"\7" + bytes(15)]
    run.room = 0
    assert run.run(bytes(64)) == 1


@pytest.mark.parametrize("before", range(0, 90, 6))
def test_a_large_record_after_other_instructions(tmp_path, before):
    text = program(
        RING + NUMBER + "".join(
            f"  %n{i} = add i64 %n, {i}\n" for i in range(before))
        + reserve(size=512) + pointer() + "".join(
            f"  %q{i} = getelementptr i8, ptr %p, i64 {8 * i}\n"
            f"  store i64 {i}, ptr %q{i}\n" for i in range(60)) + release())
    for number in range(4):
        folder = tmp_path / str(number)
        folder.mkdir()
        accepted(folder, text, BOTH)


def test_many_pointers_into_one_record(tmp_path):
    stores = "".join(
        f"  %q{i} = getelementptr i64, ptr %p, i64 {i}\n"
        f"  store i64 {i}, ptr %q{i}\n" for i in range(64))
    run = machine(
        tmp_path, RING + reserve(size=512) + pointer() + stores + release())
    assert run.run(bytes(64)) == 2
    assert run.rings["mojobpf_map1"] == [
        b"".join(i.to_bytes(8, "little") for i in range(64))]


SPLIT = "  br i1 %odd, label %yes, label %no\n"
JOIN = "  br label %join\n"


@pytest.mark.parametrize("body, records", [
    (reserve() + pointer() + release("discard"), 0),
    (reserve() + pointer() + SPLIT + "yes:\n" + release() + JOIN + "no:\n"
     + release("discard") + JOIN + "join:\n", 1),
    (reserve() + pointer() + release() + reserve("d")
     + pointer("q", "d") + release(name="q"), 2),
], ids=["discard", "either", "two-in-turn"])
def test_records_released_on_every_path(tmp_path, body, records):
    run = machine(tmp_path, NUMBER + RING + body)
    assert run.run(bytes(64)) == 2
    assert len(run.rings["mojobpf_map1"]) == records


@pytest.mark.parametrize("body, code, words", [
    (reserve() + pointer(), "MBPF307", "still holds"),
    (reserve(), "MBPF307", "still holds"),
    ("  %c = call i64 @__mojobpf_ringbuf_reserve_v1"
     "(i64 %b, i64 16, i64 0)\n", "MBPF307", "without checking"),
    (reserve() + pointer() + SPLIT + "yes:\n" + release() + JOIN + "no:\n"
     + JOIN + "join:\n", "MBPF307", "only some paths"),
    (reserve() + pointer() + release() + release("discard"), "MBPF314",
     "after it was"),
    (reserve() + pointer() + release() + "  store i8 1, ptr %p\n",
     "MBPF314", "after it was"),
    (reserve() + pointer() + release() + "  %x = load i8, ptr %p\n",
     "MBPF314", "after it was"),
    (reserve() + pointer() + release() + pointer("q"), "MBPF314",
     "after the record is gone"),
    (reserve() + pointer() + pointer("q") + release(), "MBPF307", "twice"),
    (reserve() + pointer() + reserve("d") + pointer("q", "d") + release()
     + release(name="q"), "MBPF307", "another one"),
    ("  %c = call i64 @__mojobpf_ringbuf_reserve_v1(i64 %b, i64 16, i64 0)\n"
     + pointer() + release(), "MBPF314", "checked for null"),
    (reserve().replace("label %c.none, label %c.held",
                       "label %c.held, label %c.none")
     + pointer() + release(), "MBPF307", "still holds"),
    (reserve() + pointer() + "  %q = getelementptr i8, ptr %p, i64 8\n"
     + release(name="q"), "MBPF314", "something other than the pointer"),
    (event("p") + release(), "MBPF314", "something other than the pointer"),
    (reserve() + pointer() + "  %q = getelementptr i8, ptr %p, i64 16\n"
     "  store i8 1, ptr %q\n" + release(), "MBPF314", "event record of 16"),
    (reserve() + pointer() + "  %q = getelementptr i8, ptr %p, i64 %n\n"
     "  store i8 1, ptr %q\n" + release(), "MBPF314", "not limited"),
    (reserve(size="%n") + pointer() + release(), "MBPF314", "a constant"),
    (reserve(size=0) + pointer() + release(), "MBPF314", "a constant"),
    (reserve() + "  %x = add i64 %c, 8\n" + pointer() + release(),
     "MBPF314", "other than through"),
    (reserve() + pointer() + release()
     + "  %x = add i64 %submit.p, 1\n", "MBPF316", "returns nothing"),
], ids=["kept", "kept-without-pointer", "unchecked", "one-path", "twice",
        "store-after", "load-after", "pointer-after", "two-pointers",
        "nested", "no-check", "wrong-branch", "middle", "stack", "past-end",
        "anywhere", "any-size", "no-size", "arithmetic", "result"])
def test_misused_records(tmp_path, body, code, words):
    refuse(tmp_path, NUMBER + RING + body, code, words)


def test_the_path_that_keeps_the_record_is_named(tmp_path):
    kept = (RING + NUMBER + reserve() + pointer() + SPLIT + "yes:\n"
            + release() + JOIN + "no:\n  %x = add i64 %n, 1\n" + JOIN
            + "join:\n")
    result, report, _ = lower(tmp_path, program(kept), BOTH)
    line = int(report["diagnostics"][0]["location"].removeprefix("line "))
    assert program(kept).splitlines()[line - 2].startswith("  %x = add")


def test_a_record_in_each_round_of_a_loop(tmp_path):
    body = RING + LOOP + reserve() + pointer() + "  store i64 %i, ptr %p\n" + (
        release() + AGAIN).replace("%loop ]", "%c.held ]")
    run = machine(tmp_path, body.replace("[ %next, %loop ]",
                                         "[ %next, %c.held ]"))
    assert run.run(bytes(64)) == 2
    assert run.rings["mojobpf_map1"] == [
        bytes([i]) + bytes(15) for i in range(4)]
    refuse(
        tmp_path, (RING + LOOP + reserve() + pointer() + AGAIN).replace(
            "[ %next, %loop ]", "[ %next, %c.held ]"),
        "MBPF307", "only some paths",
    )


def test_warning_for_an_unchecked_lookup_as_the_value_of_an_update(tmp_path):
    body = (MAP + key("a", 1) + key("b", 2) + LOOKUP.format("%m")
            + pointer("p", "f") + update("b", "p"))
    result, report, _ = lower(tmp_path, program(body), BOTH)
    assert result.returncode == 0, result.stderr
    assert [item["code"] for item in report["warnings"]] == ["MBPF340"]


@pytest.mark.parametrize("checked", [False, True])
def test_warning_for_a_lookup_without_a_check(tmp_path, checked):
    body = MAP + key("a", 1) + LOOKUP.format("%m") + pointer("p", "f")
    if checked:
        body += ("  %none = icmp eq i64 %f, 0\n"
                 "  br i1 %none, label %out, label %found\n"
                 "out:\n  ret i32 1\nfound:\n")
    result, report, _ = lower(
        tmp_path, program(body + "  store i64 7, ptr %p\n"), BOTH)
    assert result.returncode == 0, result.stderr
    found = report["warnings"]
    assert [item["code"] for item in found] == ["MBPF340"] * (not checked)
    if not checked:
        assert "'mojobpf_map0'" in found[0]["explanation"], found
