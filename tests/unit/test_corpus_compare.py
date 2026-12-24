# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""What the corpus comparison reports, without a kernel."""

import copy
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "harness"))

import corpus  # noqa: E402
import corpus_guest  # noqa: E402

PACKETS = [bytes(14), bytes(range(60))]


def seen(returns=(2, 3), kind=1, **maps):
    return {
        "returns": list(returns),
        "maps": {
            name: {"facts": [kind, 1, 2, 2], "entries": entries}
            for name, entries in maps.items()
        },
    }


BASE = seen(table={"05": ["0100"], "07": ["ff00"]})


def test_equal_observations_have_no_difference():
    assert corpus.difference(
        "protocols", BASE, copy.deepcopy(BASE), PACKETS
    ) is None


@pytest.mark.parametrize("other,words", [
    (seen((2, 0xFFFFFFFE), table=BASE["maps"]["table"]["entries"]),
     ("packet 1", "60 bytes", PACKETS[1][:54].hex(), "returned 3", "C -2")),
    (seen((2,)), ("ours ran 2 times", "C 1")),
    (seen(table={"05": ["0100"], "07": ["ff01"]}),
     ("map table", "key 7", "ours 255", "C 511")),
    (seen(table={"07": ["ff00"]}),
     ("map table", "key 5", "ours 1", "C no entry")),
    (seen(kind=2, table=BASE["maps"]["table"]["entries"]),
     ("map table", "[1, 1, 2, 2]", "[2, 1, 2, 2]")),
    (seen(other={}), ("['table']", "['other']")),
], ids=["return", "runs", "value", "entry", "facts", "maps"])
def test_a_difference_names_the_program_the_place_and_both_values(
    other, words
):
    text = corpus.difference("protocols", BASE, other, PACKETS)
    for word in ("program protocols",) + words:
        assert word in text, text


def test_values_are_compared_for_every_cpu():
    ours = seen(kind=6, cells={"00": ["0100", "0000"]})
    other = seen(kind=6, cells={"00": ["0100", "0200"]})
    text = corpus.difference("percpu_counters", ours, other, PACKETS)
    assert "ours [1, 0] per CPU, C [1, 2] per CPU" in text


def lru(recent):
    stored = {"%02x" % key: ["%02x00" % key] for key in range(1, 5)}
    return seen(recent=recent, all_keys=stored)


def test_survivors_of_an_eviction_may_differ_but_must_be_right():
    ours, other = lru({"01": ["0100"]}), lru({"02": ["0200"]})
    assert corpus.difference("lru_eviction", ours, other, PACKETS) is None
    for bad, words in (
        ({"01": ["0900"]}, "key 1: C holds 9, last stored 1"),
        ({"09": ["0900"]}, "key 9: C holds 9, last stored no entry"),
        ({}, "holds 0 of 4 keys in C"),
        ({"%02x" % key: ["%02x00" % key] for key in range(1, 4)},
         "holds 3 of 4 keys in C, its limit is 2"),
    ):
        text = corpus.difference("lru_eviction", ours, lru(bad), PACKETS)
        assert words in text, text


def test_idle_branches_are_reported():
    maps = {"proto_bytes": {"01": ["0100"], "06": ["0100"], "11": ["0000"]}}
    assert "want exactly [1, 2, 3]" in corpus.idle_branches(
        "protocols", seen((1, 2), **maps)
    )
    assert "map proto_bytes has nothing under [17]" in corpus.idle_branches(
        "protocols", seen((1, 2, 3), **maps)
    )
    maps["proto_bytes"]["11"] = ["0100"]
    assert corpus.idle_branches("protocols", seen((1, 2, 3), **maps)) is None
    assert "only 2 different results" in corpus.idle_branches(
        "sort_on_stack", seen((1, 2))
    )
    assert "no result from 1 to 1" in corpus.idle_branches(
        "sort_on_stack", seen(range(100, 200))
    )


@pytest.mark.parametrize("lines,reason", [
    ("back-edge from insn 7 to 8\nprocessed 0 insns (limit 1000000)",
     "back-edge from insn 7 to 8"),
    ("12: (71) r1 = *(u8 *)(r1 +0)\ninvalid access to packet, off=0\n"
     "R1 min value is outside\n\nVerification failed: Memory\n\nReason:\n"
     "  long\nprocessed 13 insns",
     "invalid access to packet, off=0; R1 min value is outside"),
    ("processed 0 insns", "no reason in the log"),
], ids=["control-flow", "explained", "empty"])
def test_a_refusal_is_reported_with_the_reason(lines, reason):
    log = "libbpf: noise\nlibbpf: -- BEGIN PROG LOAD LOG --\n" + lines
    assert corpus.refusal(log) == reason


@pytest.mark.parametrize("explanation", ["", "\nVerification failed: x\n"])
def test_the_reason_survives_a_long_log(explanation):
    log = "libbpf: -- BEGIN PROG LOAD LOG --\n" + "1: (bf) r1 = r8\n" * 999
    log += "invalid access\n" + explanation
    if explanation:
        log += "  words\n" * 999
    log += "processed 13 insns\n"
    assert corpus.refusal(corpus_guest.shorten(log)) == "invalid access"


def test_every_directory_is_listed_and_every_reference_has_a_bug():
    listed = set(corpus.PROGRAMS) | set(corpus.REFUSED)
    found = {
        name for name in os.listdir(corpus.CORPUS_DIR)
        if os.path.isdir(os.path.join(corpus.CORPUS_DIR, name))
    }
    assert found == listed
    for name in corpus.PROGRAMS:
        text = Path(corpus.CORPUS_DIR, name, "ref.c").read_text()
        assert "PLANTED_BUG" in text, name


def test_packets_are_the_same_every_time():
    first = corpus.packets()
    assert first == corpus.packets()
    assert min(map(len, first)) == 14
