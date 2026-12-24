# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Structural checks for the Mojo-built uprobe register counter object.

Builds ``examples/uprobe_counter/counter.mojo`` with ``mojobpf build``
and asserts the resulting object is a conventional BPF relocatable for
one uprobe program: EM_BPF machine type, exactly one executable
section (``uprobe``) holding exactly one function (``uprobe_entry``),
the exact license bytes, helper calls [1, 1, 2] in order (filter
lookup, count lookup, count update; no helper-ID call), the qualified
add-immediate multiset [-16, -4, -4, -4, 1], three map relocations
against the ``.maps`` symbol, a 32-byte all-zero ``.maps`` section,
and map BTF describing a two-entry array map with u32 keys and u64
values. The first instruction is pinned to the context-word load (``r6
= *(u64 *)(r1 + 0x70)``): the only context access the uprobe shape
admits. The BTF blob is compared byte-for-byte against the fixed
two-entry block and cross-checked against ``bpftool btf dump`` plus
the public map-spec readers.

Also covers the inverted mutant
(``examples/uprobe_counter/counter_inverted_mutated.mojo``): same
section, calls, immediates, first instruction, map, and BTF, but
different program bytes (inverted comparison branch), so the mutant is
proven shape-clean yet behaviorally distinct.

Profile gating is pinned in both directions: the object verifies under
``linux-bpfel-v3-uprobe`` and is refused with ``MBPF406`` under every
other registered profile.

Requires a working Mojo compiler, LLVM ``llc`` and ``bpftool`` on
PATH. A missing tool is reported as an environment failure; a failing
build is a proof failure. Neither ever passes.

Runnable directly (``python3 tests/elf/test_uprobe_struct.py``) or
under any ``test_``-style runner. Standard library only.
"""

import hashlib
import os
import shutil
import struct
import sys

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
sys.path.insert(0, os.path.join(REPO_ROOT, "tests", "harness"))
import driver  # noqa: E402
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

from mojobpf.inspect import (  # noqa: E402
    object_map_names,
    object_map_specs,
    verify_object,
)
from mojobpf.manifest import SUPPORTED_PROFILE_IDS  # noqa: E402

COUNTER_SOURCE = os.path.join(
    REPO_ROOT, "examples", "uprobe_counter", "counter.mojo"
)
MUTANT_SOURCE = os.path.join(
    REPO_ROOT,
    "examples",
    "uprobe_counter",
    "counter_inverted_mutated.mojo",
)

# Independent direct-path pins for the committed counter. The
# build-driver suite pins the same bytes through build_project;
# both paths must agree.
UPROBE_OBJECT_HASH = (
    "5f47bb59fd7edda93d34b201283a1b13d8712d0e749ea8cfda5a689306642daa"
)
MUTANT_OBJECT_HASH = (
    "affa381d2ea4e342528f88e0b000bad035583de03dd87bd68ab1084642c9359f"
)

EM_BPF = 247
ET_REL = 1
SHF_EXECINSTR = 0x4
SHT_REL = 9
SHN_UNDEF = 0
STB_GLOBAL = 1
STT_OBJECT = 1
STT_FUNC = 2
BPF_OP_ADD_IMM = 0x07
BPF_OP_CALL = 0x85
BPF_OP_EXIT = 0x95
BPF_OP_LDXDW = 0x79
R_BPF_64_64 = 1
LICENSE_BYTES = b"Apache-2.0 WITH LLVM-exception\x00"
UPROBE_SECTION = "uprobe"
UPROBE_PROFILE = "linux-bpfel-v3-uprobe"
ENTRY_SYMBOL = "uprobe_entry"
MAP_SYMBOL = "mojobpf_map0"
MAP_SECTION_SIZE = 32
EXPECTED_CALLS = [1, 1, 2]
EXPECTED_IMMS = [-16, -4, -4, -4, 1]
# The pinned context-word load: r6 = *(u64 *)(r1 + 0x70).
EXPECTED_FIRST_INSN = (BPF_OP_LDXDW, 6, 1, 0x70, 0)


class EnvironmentFailure(Exception):
    """The toolchain needed by this test is missing or broken."""


def check_tools(*tools):
    for tool in tools:
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)


def build_object(source):
    """Build one source; return (raw_ir, lowered, image, object_path)."""
    return driver.build_parts(source, driver.beside(source))


def parse_elf(image):
    """Parse headers/sections/relocations/symbols; return facts."""
    if image[:4] != b"\x7fELF":
        raise AssertionError("missing ELF magic")
    (e_type, e_machine, _e_version) = struct.unpack_from("<HHI", image, 16)
    (e_shoff,) = struct.unpack_from("<Q", image, 40)
    (e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(
        "<HHH", image, 58
    )
    sections = []
    for index in range(e_shnum):
        off = e_shoff + index * e_shentsize
        (sh_name, sh_type, sh_flags, _addr, sh_offset, sh_size) = (
            struct.unpack_from("<IIQQQQ", image, off)[:6]
        )
        sections.append(
            {
                "index": index,
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "offset": sh_offset,
                "size": sh_size,
            }
        )
    strtab = sections[e_shstrndx]
    blob = image[strtab["offset"]:strtab["offset"] + strtab["size"]]
    for section in sections:
        end = blob.index(b"\x00", section["name_off"])
        section["name"] = blob[
            section["name_off"]:end
        ].decode("ascii")
    symbols = []
    for section in sections:
        if section["name"] != ".symtab":
            continue
        count = section["size"] // 24
        link_off = (
            e_shoff + section["index"] * e_shentsize + 40
        )
        (link,) = struct.unpack_from("<I", image, link_off)
        strsec = sections[link]
        strblob = image[
            strsec["offset"]:strsec["offset"] + strsec["size"]
        ]
        for ordinal in range(count):
            off = section["offset"] + ordinal * 24
            (st_name, st_info, _other, st_shndx, _v, _s) = (
                struct.unpack_from("<IBBHQQ", image, off)
            )
            end = strblob.index(b"\x00", st_name)
            symbols.append(
                {
                    "name": strblob[st_name:end].decode("ascii"),
                    "bind": st_info >> 4,
                    "type": st_info & 0xF,
                    "shndx": st_shndx,
                }
            )
    relocations = []
    for section in sections:
        if section["type"] != SHT_REL:
            continue
        count = section["size"] // 16
        link_off = (
            e_shoff + section["index"] * e_shentsize + 40
        )
        (link,) = struct.unpack_from("<I", image, link_off)
        for ordinal in range(count):
            off = section["offset"] + ordinal * 16
            (r_offset, r_info) = struct.unpack_from("<QQ", image, off)
            relocations.append(
                {
                    "section": section["name"],
                    "offset": r_offset,
                    "sym": r_info >> 32,
                    "type": r_info & 0xFFFFFFFF,
                    "symtab_link": link,
                }
            )
    return {
        "type": e_type,
        "machine": e_machine,
        "sections": sections,
        "symbols": symbols,
        "relocations": relocations,
    }


def section_bytes(image, section):
    return image[section["offset"]:section["offset"] + section["size"]]


def decode_insns(code):
    """Decode raw code bytes into (opcode, dst, src, off, imm)."""
    if len(code) % 8 != 0:
        raise AssertionError("code size is not a whole insn count")
    insns = []
    for off in range(0, len(code), 8):
        opcode = code[off]
        regs = code[off + 1]
        (jump,) = struct.unpack_from("<h", code, off + 2)
        (imm,) = struct.unpack_from("<i", code, off + 4)
        insns.append((opcode, regs & 0xF, regs >> 4, jump, imm))
    return insns


def program_checks(image, label):
    """Shared layout assertions; return decoded section bytes."""
    elf = parse_elf(image)
    assert elf["type"] == ET_REL, "object must be relocatable"
    assert elf["machine"] == EM_BPF, "object must target EM_BPF"
    by_name = {s["name"]: s for s in elf["sections"]}
    for required in (UPROBE_SECTION, "license", ".maps", ".BTF"):
        assert required in by_name, "missing %s section" % required
    executable = [
        s["name"] for s in elf["sections"]
        if s["flags"] & SHF_EXECINSTR and s["size"] > 0
    ]
    assert executable == [UPROBE_SECTION], (
        "exactly one nonempty executable section expected, got %r"
        % executable
    )
    assert section_bytes(image, by_name["license"]) == LICENSE_BYTES, (
        "license section bytes mismatch"
    )
    funcs = [
        s for s in elf["symbols"]
        if s["type"] == STT_FUNC and s["shndx"] != SHN_UNDEF
    ]
    assert [(s["name"], s["bind"]) for s in funcs] == [
        (ENTRY_SYMBOL, STB_GLOBAL)
    ], "one global function expected: %r" % (funcs,)
    code = section_bytes(image, by_name[UPROBE_SECTION])
    insns = decode_insns(code)
    helper_ids = [
        imm for opcode, _, _, _, imm in insns if opcode == BPF_OP_CALL
    ]
    assert helper_ids == EXPECTED_CALLS, (
        "expected calls %r, got %r" % (EXPECTED_CALLS, helper_ids)
    )
    assert insns[-1][0] == BPF_OP_EXIT, "program must end in exit"
    assert insns[0] == EXPECTED_FIRST_INSN, (
        "first instruction must be the pinned context-word load, "
        "got %r" % (insns[0],)
    )
    imms = sorted(
        imm for opcode, _, _, _, imm in insns
        if opcode == BPF_OP_ADD_IMM
    )
    assert imms == EXPECTED_IMMS, (
        "expected add immediates %r, got %r" % (EXPECTED_IMMS, imms)
    )
    maps = [
        s for s in elf["symbols"]
        if s["name"] == MAP_SYMBOL and s["type"] == STT_OBJECT
    ]
    assert len(maps) == 1, "one map object symbol expected"
    rel_section = ".rel" + UPROBE_SECTION
    hits = [
        r for r in elf["relocations"] if r["section"] == rel_section
    ]
    assert len(hits) == 3, (
        "three map relocations expected, got %r" % (hits,)
    )
    for rel in hits:
        assert rel["type"] == R_BPF_64_64, rel
        target = elf["symbols"][rel["sym"]]
        assert target["name"] == MAP_SYMBOL, target
    assert section_bytes(image, by_name[".maps"]) == (
        b"\x00" * MAP_SECTION_SIZE
    ), ".maps must be 32 zero bytes"
    return by_name


def test_uprobe_object_matches_pin():
    check_tools("mojo", "llc")
    observed = hashlib.sha256(build_object(COUNTER_SOURCE)[2]).hexdigest()
    assert observed == UPROBE_OBJECT_HASH, (
        "object mismatch: observed %s expected %s"
        % (observed, UPROBE_OBJECT_HASH)
    )
    print("PASS object matches its pin")


def test_uprobe_program_layout():
    check_tools("mojo", "llc")
    _, _, image, _ = build_object(COUNTER_SOURCE)
    program_checks(image, "base")
    print(
        "PASS calls [1, 1, 2], ctx+112 first load, "
        "imms [-16, -4, -4, -4, 1], 3 map relocations"
    )


def test_uprobe_map_btf():
    check_tools("mojo", "llc", "bpftool")
    _, _, _, object_path = build_object(COUNTER_SOURCE)
    assert driver.map_facts(object_path) == {MAP_SYMBOL: (2, 4, 8, 2)}
    assert object_map_specs(object_path) == ((MAP_SYMBOL, 2, 2),)
    assert object_map_names(object_path) == (MAP_SYMBOL,)
    print("PASS two-entry array BTF (u32 key, u64 value)")


def test_uprobe_mutant_shares_shape():
    check_tools("mojo", "llc")
    base_raw, _, base_image, _ = build_object(COUNTER_SOURCE)
    mut_raw, _, mut_image, _ = build_object(MUTANT_SOURCE)
    assert "xor i1" in base_raw, "base must invert the comparison"
    assert "xor i1" not in mut_raw, "mutant must branch directly"
    assert mut_image != base_image, "mutant bytes must differ"
    observed = hashlib.sha256(mut_image).hexdigest()
    assert observed == MUTANT_OBJECT_HASH, (
        "mutant object mismatch: observed %s expected %s"
        % (observed, MUTANT_OBJECT_HASH)
    )
    program_checks(mut_image, "mutant")
    print("PASS inverted mutant: same shape, distinct bytes")


def test_uprobe_profile_gating():
    check_tools("mojo", "llc")
    _, _, _, object_path = build_object(COUNTER_SOURCE)
    report = verify_object(
        object_path,
        UPROBE_PROFILE,
        "Apache-2.0 WITH LLVM-exception",
        "Apache-2.0 WITH LLVM-exception",
    )
    assert report.ok, (
        "uprobe object must verify under the uprobe profile: %r"
        % ([d.code for d in report.unsupported],)
    )
    for profile in SUPPORTED_PROFILE_IDS:
        if profile == UPROBE_PROFILE:
            continue
        refused = verify_object(
            object_path,
            profile,
            "Apache-2.0 WITH LLVM-exception",
            "Apache-2.0 WITH LLVM-exception",
        )
        assert refused.ok is False, profile
        codes = [d.code for d in refused.unsupported]
        assert "MBPF406" in codes, (profile, codes)
    print("PASS uprobe object gated to the uprobe profile")


def main():
    if not __debug__:
        print("REFUSED: must not run under python -O (asserts stripped)")
        return 2
    try:
        check_tools("mojo", "llc", "bpftool")
    except EnvironmentFailure as exc:
        print("ENVIRONMENT FAILURE: %s" % exc)
        return 3
    for path in (COUNTER_SOURCE, MUTANT_SOURCE):
        if not os.path.isfile(path):
            print("ENVIRONMENT FAILURE: missing source %s" % path)
            return 3
    failures = 0
    for name in (
        "test_uprobe_object_matches_pin",
        "test_uprobe_program_layout",
        "test_uprobe_map_btf",
        "test_uprobe_mutant_shares_shape",
        "test_uprobe_profile_gating",
    ):
        try:
            globals()[name]()
        except EnvironmentFailure as exc:
            print("ENVIRONMENT FAILURE in %s: %s" % (name, exc))
            return 3
        except AssertionError as exc:
            print("FAIL %s: %s" % (name, exc))
            failures += 1
        else:
            print("PASS %s" % name)
    if failures:
        return 1
    print("uprobe structure: shape, calls, ctx load, BTF, gating")
    return 0


if __name__ == "__main__":
    sys.exit(main())
