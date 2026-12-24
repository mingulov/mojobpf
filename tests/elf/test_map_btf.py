# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Structural checks for the Mojo-built map round-trip object.

Builds ``tests/compile/map_roundtrip.mojo`` with ``mojobpf build`` and
asserts the resulting object is a conventional BPF relocatable using
one helper-based map round trip: EM_BPF machine type, exactly one
executable section holding exactly one function (``xdp_entry``), the
exact license bytes, exactly one ``call 1`` (lookup) and one ``call
2`` (update), two map relocations against the ``.maps`` symbol, a
32-byte all-zero ``.maps`` section, and map BTF describing a one-entry
array map with u32 keys and u64 values. The BTF blob is parsed with a
minimal pure-Python reader and cross-checked against ``bpftool btf
dump``.

Also covers the compile-time negative:
``tests/compile/map_nomap.mojo`` passes a number where a map belongs,
and the build refuses it.

Requires a working Mojo compiler, LLVM ``llc`` and ``bpftool`` on
PATH. A missing tool is reported as an environment failure; a failing
build is a proof failure. Neither ever passes.

Runnable directly (``python3 tests/elf/test_map_btf.py``) or under any
``test_``-style runner. Standard library only.
"""

import os
import re
import shutil
import struct
import sys
import tempfile

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
sys.path.insert(0, os.path.join(REPO_ROOT, "tests", "harness"))
import driver  # noqa: E402
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))


ROUNDTRIP_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "map_roundtrip.mojo"
)
NOMAP_SOURCE = os.path.join(REPO_ROOT, "tests", "compile", "map_nomap.mojo")

# Adapted-IR hash of the packet-classifier program. The adapter must keep
# producing byte-identical output for that input (classifier mode).

EM_BPF = 247
ET_REL = 1
SHF_EXECINSTR = 0x4
SHT_REL = 9
SHT_RELA = 4
SHN_UNDEF = 0
STB_GLOBAL = 1
STT_OBJECT = 1
STT_FUNC = 2
BPF_OP_CALL = 0x85
BPF_OP_EXIT = 0x95
R_BPF_64_64 = 1
R_BPF_64_NODYLD32 = 4
LICENSE_BYTES = b"Apache-2.0 WITH LLVM-exception\x00"
MAP_SYMBOL = "mojobpf_map0"
MAP_SECTION_SIZE = 32
# Fixed adapter-emitted blob: 24-byte header + 276 type bytes + 97 string
# bytes describing the one-entry array map (u32 key, u64 value).

DEFINE_RE = re.compile(r"^define\s+\S+\s+i32\s+@xdp_entry\(ptr[^)]*\)")
LOOKUP_RE = re.compile(
    r"call i64 @__mojobpf_lookup_v1\(i64 %\S+, ptr %\S+\)"
)
UPDATE_RE = re.compile(
    r"call i64 @__mojobpf_update_v1"
    r"\(i64 %\S+, ptr %\S+, ptr %\S+, i64 0\)"
)


class EnvironmentFailure(Exception):
    """The toolchain needed by this test is missing or broken."""


def check_tools(*tools):
    for tool in tools:
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)


def build_object():
    """Build the round trip; return (raw_ir, object_bytes)."""
    check_tools("mojo", "llc")
    raw_ir, _, image, _ = driver.build_parts(
        ROUNDTRIP_SOURCE, driver.manifest(ROUNDTRIP_SOURCE, ("array", 1))
    )
    return raw_ir, image


_CACHED = {}


def built():
    if "build" not in _CACHED:
        _CACHED["build"] = build_object()
    return _CACHED["build"]


def parse_elf(image):
    """Parse headers/sections/relocations/symbols; return string-keyed facts."""
    if image[:4] != b"\x7fELF":
        raise AssertionError("missing ELF magic")
    ei_class, ei_data = image[4], image[5]
    (e_type, e_machine, e_version) = struct.unpack_from("<HHI", image, 16)
    (e_shoff,) = struct.unpack_from("<Q", image, 40)
    (e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from("<HHH", image, 58)
    sections = []
    for index in range(e_shnum):
        off = e_shoff + index * e_shentsize
        (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size) = (
            struct.unpack_from("<IIQQQQ", image, off)[:6]
        )
        (sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(
            "<IIQQ", image, off + 40
        )
        sections.append(
            {
                "index": index,
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            }
        )
    strtab = sections[e_shstrndx]
    strbase = strtab["offset"]
    for section in sections:
        end = image.index(b"\x00", strbase + section["name_off"])
        section["name"] = image[
            strbase + section["name_off"] : end
        ].decode("ascii")
    symbols = []
    for section in sections:
        if section["name"] != ".symtab":
            continue
        count = section["size"] // 24
        strsec = sections[section["link"]]
        for i in range(count):
            off = section["offset"] + i * 24
            (st_name, st_info, st_other, st_shndx, st_value, st_size) = (
                struct.unpack_from("<IBBHQQ", image, off)
            )
            end = image.index(b"\x00", strsec["offset"] + st_name)
            name = image[strsec["offset"] + st_name : end].decode("ascii")
            symbols.append(
                {
                    "name": name,
                    "bind": st_info >> 4,
                    "type": st_info & 0xF,
                    "shndx": st_shndx,
                    "value": st_value,
                    "size": st_size,
                }
            )
    relocations = []
    for section in sections:
        if section["type"] == SHT_REL:
            count = section["size"] // 16
            for i in range(count):
                off = section["offset"] + i * 16
                (r_offset, r_info) = struct.unpack_from("<QQ", image, off)
                relocations.append(
                    {
                        "section": section["name"],
                        "target": section["info"],
                        "offset": r_offset,
                        "sym": r_info >> 32,
                        "type": r_info & 0xFFFFFFFF,
                    }
                )
        elif section["type"] == SHT_RELA:
            count = section["size"] // 24
            for i in range(count):
                off = section["offset"] + i * 24
                (r_offset, r_info, _) = struct.unpack_from("<QQq", image, off)
                relocations.append(
                    {
                        "section": section["name"],
                        "target": section["info"],
                        "offset": r_offset,
                        "sym": r_info >> 32,
                        "type": r_info & 0xFFFFFFFF,
                    }
                )
    return {
        "class": ei_class,
        "data": ei_data,
        "type": e_type,
        "machine": e_machine,
        "sections": sections,
        "symbols": symbols,
        "relocations": relocations,
        "image": image,
    }


def section_bytes(elf, section):
    return elf["image"][section["offset"] : section["offset"] + section["size"]]


def test_entry_signature():
    raw_ir, _ = built()
    defines = [
        line.strip()
        for line in raw_ir.splitlines()
        if line.strip().startswith("define ")
    ]
    assert len(defines) == 1, "expected one define, got %d" % len(defines)
    assert DEFINE_RE.match(defines[0]), (
        "entry signature is not i32 @xdp_entry(ptr...): %r" % defines[0]
    )
    assert len(LOOKUP_RE.findall(raw_ir)) == 1, "expected one lookup call"
    assert len(UPDATE_RE.findall(raw_ir)) == 1, "expected one update call"


def test_machine_and_layout():
    _, image = built()
    elf = parse_elf(image)
    assert elf["class"] == 2, "not a 64-bit object"
    assert elf["data"] == 1, "not little-endian"
    assert elf["type"] == ET_REL, "not a relocatable object"
    assert elf["machine"] == EM_BPF, (
        "machine type %d is not EM_BPF (%d)" % (elf["machine"], EM_BPF)
    )


def test_single_entrypoint():
    _, image = built()
    elf = parse_elf(image)
    by_name = {s["name"]: s for s in elf["sections"]}
    for required in ("xdp", "license", ".maps", ".BTF"):
        assert required in by_name, "missing %s section" % required
    executable = [
        s
        for s in elf["sections"]
        if s["flags"] & SHF_EXECINSTR and s["size"] > 0
    ]
    assert [s["name"] for s in executable] == ["xdp"], (
        "non-empty executable sections must be exactly [xdp], got %r"
        % [s["name"] for s in executable]
    )
    xdp = by_name["xdp"]
    assert xdp["size"] > 0 and xdp["size"] % 8 == 0, (
        "xdp section size %d is not a positive insn multiple" % xdp["size"]
    )
    funcs = [
        s for s in elf["symbols"] if s["type"] == STT_FUNC and s["shndx"] != 0
    ]
    assert [(f["name"], f["shndx"]) for f in funcs] == [
        ("xdp_entry", xdp["index"])
    ], "expected only xdp_entry as a defined function, got %r"
    assert section_bytes(elf, by_name["license"]) == LICENSE_BYTES, (
        "license section bytes mismatch"
    )
    undefined = [s["name"] for s in elf["symbols"] if s["shndx"] == SHN_UNDEF]
    undefined = [name for name in undefined if name]
    assert not undefined, "undefined symbols: %s" % ", ".join(undefined)


def test_helper_calls_present():
    _, image = built()
    elf = parse_elf(image)
    by_name = {s["name"]: s for s in elf["sections"]}
    code = section_bytes(elf, by_name["xdp"])
    assert len(code) % 8 == 0, "xdp code is not an insn multiple"
    helper_ids = []
    saw_exit = False
    for off in range(0, len(code), 8):
        opcode = code[off]
        if opcode == BPF_OP_CALL:
            (imm,) = struct.unpack_from("<i", code, off + 4)
            helper_ids.append(imm)
        elif opcode == BPF_OP_EXIT:
            saw_exit = True
    assert helper_ids == [1, 2], (
        "expected exactly [lookup, update] helper calls, got %r" % helper_ids
    )
    assert saw_exit, "xdp code has no exit instruction"


def test_map_section_and_relocations():
    _, image = built()
    elf = parse_elf(image)
    by_name = {s["name"]: s for s in elf["sections"]}
    maps = by_name[".maps"]
    assert maps["size"] == MAP_SECTION_SIZE, (
        ".maps size %d, expected %d" % (maps["size"], MAP_SECTION_SIZE)
    )
    assert section_bytes(elf, maps) == bytes(MAP_SECTION_SIZE), (
        ".maps must be all zero bytes (values live in BTF)"
    )
    matches = [s for s in elf["symbols"] if s["name"] == MAP_SYMBOL]
    assert len(matches) == 1, "expected one %s symbol" % MAP_SYMBOL
    sym = matches[0]
    assert sym["type"] == STT_OBJECT and sym["shndx"] == maps["index"], (
        "%s must be an object in .maps" % MAP_SYMBOL
    )
    assert sym["bind"] == STB_GLOBAL, (
        "%s must be a global symbol (mirrors the reference)" % MAP_SYMBOL
    )
    xdp = by_name["xdp"]
    btf = by_name[".BTF"]
    map_relocs = [
        r
        for r in elf["relocations"]
        if r["target"] == xdp["index"]
        and elf["symbols"][r["sym"]]["name"] == MAP_SYMBOL
    ]
    assert len(map_relocs) == 2, (
        "expected two xdp relocations against %s, got %d"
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


def test_map_btf():
    check_tools("bpftool")
    _, image = built()
    workdir = tempfile.mkdtemp(prefix="mojo-map-btf-")
    object_path = os.path.join(workdir, "map_roundtrip.bpf.o")
    with open(object_path, "wb") as handle:
        handle.write(image)
    assert driver.map_facts(object_path) == {MAP_SYMBOL: (2, 4, 8, 1)}


def test_missing_map_refused():
    """A number in place of a map does not build."""
    check_tools("mojo")
    said = driver.refusal(
        NOMAP_SOURCE, driver.manifest(NOMAP_SOURCE, ("array", 1))
    )
    assert said.startswith("MBPF314 ") and "map" in said, said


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
    print("map object: helper, relocation and BTF checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
