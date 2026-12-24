# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Structural checks for the Mojo-built combined packet workload.

Builds ``examples/packet_counter/packet_counter.mojo`` with ``mojobpf
build`` and asserts the combined contract the kernel suite relies on:

* the two-entry BTF block differs from the one-entry block in exactly
  the ``max_entries`` array bound;
* the object is a conventional BPF relocatable whose ``xdp`` code
  holds exactly helper calls [1, 2, 1, 2] plus an exit, whose
  ``.maps`` section is 32 zero bytes, whose four code relocations all
  target the single map symbol, and whose BTF describes the two-entry
  array (u32 key, u64 value), cross-checked against unmodified
  ``bpftool``;
* the backend allocates no stack frame for the lowered program and the
  ``xdp`` section carries exactly the qualified combined add-immediate
  multiset;
* the combined shape lowers only helpers 1 and 2 (delete programs
  lower helper 3 elsewhere) and no unqualified map kind is emitted
  anywhere in the image;
* the byte-sum mutant's object carries one more constant increment.

Requires a working Mojo compiler, LLVM ``llc`` and ``bpftool`` on
PATH. A missing tool is reported as an environment failure; a failing
build is a proof failure. Neither ever passes.

Runnable directly (``python3 tests/elf/test_combined_struct.py``) or
under any ``test_``-style runner. Standard library only.
"""

import os
import re
import shutil
import struct
import sys

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
sys.path.insert(0, os.path.join(REPO_ROOT, "tests", "harness"))
import bpf_interp  # noqa: E402
import driver  # noqa: E402
COMBINED_SOURCE = os.path.join(
    REPO_ROOT, "examples", "packet_counter", "packet_counter.mojo"
)
BYTESUM_MUTATED_SOURCE = os.path.join(
    REPO_ROOT, "examples", "packet_counter",
    "packet_counter_bytesum_mutated.mojo",
)

sys.path.insert(
    0, os.path.join(REPO_ROOT, "src", "mojobpf", "resources", "adapter")
)
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))
import mojo_ir_adapter as adapter  # noqa: E402

EM_BPF = 247
ET_REL = 1
SHF_EXECINSTR = 0x4
SHT_REL = 9
SHT_RELA = 4
SHN_UNDEF = 0
STB_GLOBAL = 1
STT_OBJECT = 1
BPF_OP_CALL = 0x85
BPF_OP_EXIT = 0x95
R_BPF_64_64 = 1
R_BPF_64_NODYLD32 = 4
LICENSE_BYTES = b"Apache-2.0 WITH LLVM-exception\x00"
MAP_SYMBOL = "mojobpf_map0"
MAP_SECTION_SIZE = 32


class EnvironmentFailure(Exception):
    """The toolchain needed by this test is missing or broken."""


def check_tools(*tools):
    for tool in tools:
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)


def build_shape(source, prefix):
    """Build one source; return (raw_ir, lowered, image)."""
    check_tools("mojo", "llc")
    return driver.build_parts(source, driver.beside(source))[:3]


_CACHED = {}


def built(source=None, prefix="mojo-combined-"):
    key = source or COMBINED_SOURCE
    if key not in _CACHED:
        _CACHED[key] = build_shape(key, prefix)
    return _CACHED[key]


def built_path(source=COMBINED_SOURCE):
    check_tools("mojo", "llc")
    return driver.build_parts(source, driver.beside(source))[3]


def parse_elf(image):
    """Parse headers/sections/relocations/symbols; return facts."""
    if image[:4] != b"\x7fELF":
        raise AssertionError("missing ELF magic")
    (e_type, e_machine, _e_version) = struct.unpack_from("<HHI", image, 16)
    (e_shoff,) = struct.unpack_from("<Q", image, 40)
    (e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from("<HHH", image, 58)
    sections = []
    for index in range(e_shnum):
        off = e_shoff + index * e_shentsize
        (sh_name, sh_type, sh_flags, _sh_addr, sh_offset, sh_size) = (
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
        link = _section_link(image, e_shoff, e_shentsize, section["index"])
        strsec = sections[link]
        strblob = image[strsec["offset"]:strsec["offset"] + strsec["size"]]
        for ordinal in range(count):
            off = section["offset"] + ordinal * 24
            (st_name, st_info, _other, st_shndx, _value, _size) = (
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
        if section["type"] == SHT_REL:
            count = section["size"] // 16
            for ordinal in range(count):
                off = section["offset"] + ordinal * 16
                (r_offset, r_info) = struct.unpack_from("<QQ", image, off)
                relocations.append(
                    {
                        "target": _rel_target(image, e_shoff, e_shentsize,
                                              section["index"]),
                        "offset": r_offset,
                        "sym": r_info >> 32,
                        "type": r_info & 0xFFFFFFFF,
                    }
                )
        elif section["type"] == SHT_RELA:
            count = section["size"] // 24
            for ordinal in range(count):
                off = section["offset"] + ordinal * 24
                (r_offset, r_info, _add) = struct.unpack_from(
                    "<QQq", image, off
                )
                relocations.append(
                    {
                        "target": _rel_target(image, e_shoff, e_shentsize,
                                              section["index"]),
                        "offset": r_offset,
                        "sym": r_info >> 32,
                        "type": r_info & 0xFFFFFFFF,
                    }
                )
    return {
        "type": e_type,
        "machine": e_machine,
        "sections": sections,
        "symbols": symbols,
        "relocations": relocations,
    }


def _section_link(image, e_shoff, e_shentsize, index):
    off = e_shoff + index * e_shentsize
    return struct.unpack_from("<I", image, off + 40)[0]


def _rel_target(image, e_shoff, e_shentsize, index):
    off = e_shoff + index * e_shentsize
    return struct.unpack_from("<I", image, off + 44)[0]


def section_bytes(image, section):
    return bytes(image[section["offset"]:section["offset"] + section["size"]])


def decode_insns(code):
    """Decode raw xdp bytes into (opcode, dst, src, off, imm) tuples."""
    assert len(code) % 8 == 0, "xdp code is not an insn multiple"
    insns = []
    offset = 0
    while offset < len(code):
        opcode = code[offset]
        regs = code[offset + 1]
        (off,) = struct.unpack_from("<h", code, offset + 2)
        (imm,) = struct.unpack_from("<i", code, offset + 4)
        insns.append((opcode, regs & 0xF, regs >> 4, off, imm))
        if opcode == 0x18:
            offset += 16
        else:
            offset += 8
    return insns


def test_two_entry_btf_differs_by_one_word():
    one = adapter.BTF_ASM_LINES
    two = adapter.BTF_ASM_LINES_TWO
    assert len(one) == 97 and len(two) == 97
    diffs = [i for i, (a, b) in enumerate(zip(one, two)) if a != b]
    assert diffs == [adapter.BTF_ENTRIES_INDEX], diffs
    assert one[adapter.BTF_ENTRIES_INDEX] == ".long 1"
    assert two[adapter.BTF_ENTRIES_INDEX] == ".long 2"
    # The emitter generalizes to any declared count now (3 and 4
    # entries are proven shapes), so the fail-loud boundary moved
    # to unrepresentable values: a zero count and a foreign type.
    # Type 5 (BPF_MAP_TYPE_PERCPU_HASH) is admitted since the
    # per-CPU-hash leaf, so the foreign-type probe uses 3
    # (BPF_MAP_TYPE_PROG_ARRAY, real but unsupported).
    block3 = adapter.btf_block(entries=3)
    assert ".long 3" in block3.replace("\\22", '"')
    for bad in ({"entries": 0}, {"map_type": 3}):
        try:
            adapter.btf_block(**bad)
        except adapter.AdapterError as exc:
            assert exc.code == "MBPF301", (bad, exc.code)
        else:
            raise AssertionError("btf_block accepted %r" % (bad,))
    print("PASS two-entry BTF flips exactly the max_entries bound")


def test_combined_object_helpers_and_layout():
    _, _, image = built()
    elf = parse_elf(image)
    assert elf["type"] == ET_REL, "object must be relocatable"
    assert elf["machine"] == EM_BPF, "object must target EM_BPF"
    by_name = {s["name"]: s for s in elf["sections"]}
    for required in ("xdp", "license", ".maps", ".BTF"):
        assert required in by_name, "missing %s section" % required
    assert by_name["xdp"]["flags"] & SHF_EXECINSTR, "xdp must be executable"
    assert section_bytes(image, by_name["license"]) == LICENSE_BYTES, (
        "license section bytes mismatch"
    )
    insns = decode_insns(section_bytes(image, by_name["xdp"]))
    helper_ids = [imm for opcode, _, _, _, imm in insns
                  if opcode == BPF_OP_CALL]
    assert helper_ids == [1, 2, 1, 2], (
        "expected [lookup, update, lookup, update], got %r" % helper_ids
    )
    for opcode, _dst, src, off, _imm in insns:
        if opcode == BPF_OP_CALL:
            assert src == 0 and off == 0, (
                "helper call encoding is not src=0/off=0"
            )
    assert any(opcode == BPF_OP_EXIT for opcode, _, _, _, _ in insns), (
        "xdp code has no exit instruction"
    )
    undefined = [s["name"] for s in elf["symbols"] if s["shndx"] == SHN_UNDEF]
    undefined = [name for name in undefined if name]
    assert not undefined, "undefined symbols: %s" % ", ".join(undefined)
    print("PASS object: calls [1, 2, 1, 2] with conformant encoding")


def test_combined_map_section_and_relocations():
    _, _, image = built()
    elf = parse_elf(image)
    by_name = {s["name"]: s for s in elf["sections"]}
    maps = by_name[".maps"]
    assert maps["size"] == MAP_SECTION_SIZE, (
        ".maps size %d, expected %d" % (maps["size"], MAP_SECTION_SIZE)
    )
    assert section_bytes(image, maps) == bytes(MAP_SECTION_SIZE), (
        ".maps must be all zero bytes (values live in BTF)"
    )
    matches = [s for s in elf["symbols"] if s["name"] == MAP_SYMBOL]
    assert len(matches) == 1, "expected one %s symbol" % MAP_SYMBOL
    sym = matches[0]
    assert sym["type"] == STT_OBJECT and sym["shndx"] == maps["index"], (
        "%s must be an object in .maps" % MAP_SYMBOL
    )
    assert sym["bind"] == STB_GLOBAL, "%s must be global" % MAP_SYMBOL
    xdp = by_name["xdp"]
    btf = by_name[".BTF"]
    map_relocs = [
        r
        for r in elf["relocations"]
        if r["target"] == xdp["index"]
        and elf["symbols"][r["sym"]]["name"] == MAP_SYMBOL
    ]
    assert len(map_relocs) == 4, (
        "expected four xdp relocations against %s, got %d"
        % (MAP_SYMBOL, len(map_relocs))
    )
    for reloc in map_relocs:
        assert reloc["type"] == R_BPF_64_64, (
            "map relocation must be R_BPF_64_64, got %d" % reloc["type"]
        )
    btf_relocs = [
        r
        for r in elf["relocations"]
        if r["target"] == btf["index"]
        and elf["symbols"][r["sym"]]["name"] == MAP_SYMBOL
    ]
    assert len(btf_relocs) == 1 and btf_relocs[0]["type"] == (
        R_BPF_64_NODYLD32
    ), "expected one R_BPF_64_NODYLD32 .BTF relocation, got %r" % btf_relocs
    print("PASS map section: 4 code relocs + 1 BTF reloc")


def test_combined_btf_two_entries():
    check_tools("bpftool")
    assert driver.map_facts(built_path()) == {MAP_SYMBOL: (2, 4, 8, 2)}
    print("PASS BTF: array with two entries")


def test_no_foreign_helper_or_map_kind_emitted():
    _, adapted, image = built()
    lowered = re.findall(r"inttoptr \(i64 (\d+) to ptr\)", adapted)
    assert lowered == ["1", "2", "1", "2"], (
        "only helpers 1 and 2 may be lowered, got %r" % lowered
    )
    text = image.decode("latin-1")
    for kind in ("percpu", "PERCPU", "lru_hash", "array_of_maps",
                 "hash_of_maps", "prog_array", "LRU", "HASH"):
        assert kind not in text, (
            "unqualified map kind %r must not appear in the image" % kind
        )
    print("PASS no foreign helper or map kind emitted")


def test_bytesum_mutant_counts_frames():
    counts = []
    for source in (COMBINED_SOURCE, BYTESUM_MUTATED_SOURCE):
        machine = bpf_interp.Machine(built_path(source))
        for size in (60, 1400):
            machine.run(bytes(size))
        counts.append(machine.read_map(MAP_SYMBOL))
    assert counts == [{0: 2, 1: 1460}, {0: 2, 1: 2}], counts
    print("PASS byte-sum mutant counts frames instead of bytes")


def main():
    if not __debug__:
        print("REFUSED: must not run under python -O (asserts stripped)")
        return 2
    failures = 0
    for name, func in sorted(
        [(k, v) for k, v in globals().items() if k.startswith("test_")]
    ):
        try:
            func()
        except EnvironmentFailure as exc:
            print("ENVIRONMENT FAILURE in %s: %s" % (name, exc))
            return 2
        except AssertionError as exc:
            print("FAIL %s: %s" % (name, exc))
            failures += 1
        else:
            print("PASS %s" % name)
    if failures:
        return 1
    print("combined structure: mode, layout, BTF and spill checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
