# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Structure proof for the generalized map shapes.

Builds every map count family (read-modify-write pairs, deletions)
over every supported entry count (1 to 4) in four map kinds (array,
per-CPU array, hash, LRU hash) plus the per-CPU combined workload with
``mojobpf build``, then proves the structural contract per shape: the
exact helper-call bytes, the BTF map attributes (kind and count), the
map-section layout and relocation counts, and bpftool acceptance of the emitted BTF. The kind of the map
must change nothing in the code. There is no iteration family: the kernel offers no
`map_get_next_key`-style helper, and the callback-based
`for_each_map_elem` helper is outside the subset's scope. A key past
the last entry is refused.

Needs the Mojo compiler, LLVM llc, and bpftool on PATH; missing tools
are an environment failure, never a pass.

Runnable directly (``python3 tests/elf/test_generalized_maps.py``) or
under any ``test_``-style runner. Standard library only.
"""

import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
sys.path.insert(0, os.path.join(REPO_ROOT, "tests", "harness"))
import driver  # noqa: E402
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))


COMPILE_DIR = os.path.join(REPO_ROOT, "tests", "compile")
MAP_SYMBOL = "mojobpf_map0"

ET_REL = 1
EM_BPF = 247
SHT_REL = 9
SHT_RELA = 4
R_BPF_64_64 = 1

BPF_OP_CALL = 0x85
BPF_OP_LD_IMM64 = 0x18

# (shape name, source file, family, entries, kind, helper calls).
# Rows across kinds share code shapes; only the BTF kind word
# and the kind tags differ.
SHAPES = (
    ("rmw2", "maps_rmw2.mojo", "map", 2, "array", (1, 2, 1, 2)),
    ("rmw3", "maps_rmw3.mojo", "map", 3, "array", (1, 2, 1, 2, 1, 2)),
    (
        "rmw4", "maps_rmw4.mojo", "map", 4, "array",
        (1, 2, 1, 2, 1, 2, 1, 2),
    ),
    ("del1", "maps_delete1.mojo", "delete", 1, "array", (3,)),
    ("del2", "maps_delete2.mojo", "delete", 2, "array", (3, 3)),
    ("del3", "maps_delete3.mojo", "delete", 3, "array", (3, 3, 3)),
    ("del4", "maps_delete4.mojo", "delete", 4, "array", (3, 3, 3, 3)),
    ("pcpu_rmw1", "percpu_rmw1.mojo", "map", 1, "percpu_array", (1, 2)),
    (
        "pcpu_rmw2", "percpu_rmw2.mojo", "map", 2, "percpu_array",
        (1, 2, 1, 2),
    ),
    (
        "pcpu_rmw3", "percpu_rmw3.mojo", "map", 3, "percpu_array",
        (1, 2, 1, 2, 1, 2),
    ),
    (
        "pcpu_rmw4", "percpu_rmw4.mojo", "map", 4, "percpu_array",
        (1, 2, 1, 2, 1, 2, 1, 2),
    ),
    ("pcpu_del1", "percpu_delete1.mojo", "delete", 1, "percpu_array", (3,)),
    (
        "pcpu_del2", "percpu_delete2.mojo", "delete", 2, "percpu_array",
        (3, 3),
    ),
    (
        "pcpu_del3", "percpu_delete3.mojo", "delete", 3, "percpu_array",
        (3, 3, 3),
    ),
    (
        "pcpu_del4", "percpu_delete4.mojo", "delete", 4, "percpu_array",
        (3, 3, 3, 3),
    ),
    (
        "pcpu_comb", "percpu_combined.mojo", "combined", 2,
        "percpu_array", (1, 2, 1, 2),
    ),
    ("hash_rmw1", "hash_rmw1.mojo", "map", 1, "hash", (1, 2)),
    (
        "hash_rmw2", "hash_rmw2.mojo", "map", 2, "hash",
        (1, 2, 1, 2),
    ),
    (
        "hash_rmw3", "hash_rmw3.mojo", "map", 3, "hash",
        (1, 2, 1, 2, 1, 2),
    ),
    (
        "hash_rmw4", "hash_rmw4.mojo", "map", 4, "hash",
        (1, 2, 1, 2, 1, 2, 1, 2),
    ),
    ("hash_del1", "hash_delete1.mojo", "delete", 1, "hash", (3,)),
    (
        "hash_del2", "hash_delete2.mojo", "delete", 2, "hash",
        (3, 3),
    ),
    (
        "hash_del3", "hash_delete3.mojo", "delete", 3, "hash",
        (3, 3, 3),
    ),
    (
        "hash_del4", "hash_delete4.mojo", "delete", 4, "hash",
        (3, 3, 3, 3),
    ),
    ("lru_rmw1", "lru_rmw1.mojo", "map", 1, "lru_hash", (1, 2)),
    (
        "lru_rmw2", "lru_rmw2.mojo", "map", 2, "lru_hash",
        (1, 2, 1, 2),
    ),
    (
        "lru_rmw3", "lru_rmw3.mojo", "map", 3, "lru_hash",
        (1, 2, 1, 2, 1, 2),
    ),
    (
        "lru_rmw4", "lru_rmw4.mojo", "map", 4, "lru_hash",
        (1, 2, 1, 2, 1, 2, 1, 2),
    ),
    ("lru_del1", "lru_delete1.mojo", "delete", 1, "lru_hash", (3,)),
    (
        "lru_del2", "lru_delete2.mojo", "delete", 2, "lru_hash",
        (3, 3),
    ),
    (
        "lru_del3", "lru_delete3.mojo", "delete", 3, "lru_hash",
        (3, 3, 3),
    ),
    (
        "lru_del4", "lru_delete4.mojo", "delete", 4, "lru_hash",
        (3, 3, 3, 3),
    ),
)

KIND_IDS = {
    "array": 2, "percpu_array": 6, "hash": 1, "lru_hash": 9,
    "percpu_hash": 5,
}


class EnvironmentFailure(Exception):
    """The toolchain needed by this test is missing or broken."""


def check_tools(*tools):
    for tool in tools:
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)


def run_step(argv, timeout=600):
    return subprocess.run(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


_BUILT = {}
_PATHS = {}


def map_facts(name):
    built(name)
    return driver.map_facts(_PATHS[name])


def built(name):
    if name not in _BUILT:
        row, = [row for row in SHAPES if row[0] == name]
        source = os.path.join(COMPILE_DIR, row[1])
        profile = {
            "hash": "linux-bpfel-v3-hash", "lru_hash": "linux-bpfel-v3-lru",
        }.get(row[4], "linux-bpfel-v3")
        *_BUILT[name], _PATHS[name] = driver.build_parts(
            source,
            driver.manifest(source, (row[4], row[3]), profile=profile),
        )
    return _BUILT[name]


def parse_elf(image):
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
        (sh_name, sh_type, _flags, _addr, sh_offset, sh_size) = (
            struct.unpack_from("<IIQQQQ", image, off)[:6]
        )
        sections.append(
            {
                "index": index,
                "name_off": sh_name,
                "type": sh_type,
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
            (st_name, _info, _other, st_shndx, _value, _size) = (
                struct.unpack_from("<IBBHQQ", image, off)
            )
            end = strblob.index(b"\x00", st_name)
            symbols.append(
                {
                    "name": strblob[st_name:end].decode("ascii"),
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
                        "target": _rel_target(
                            image, e_shoff, e_shentsize, section["index"]
                        ),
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
                        "target": _rel_target(
                            image, e_shoff, e_shentsize, section["index"]
                        ),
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
    (link,) = struct.unpack_from(
        "<I", image, e_shoff + index * e_shentsize + 40
    )
    return link


def _section_info(image, e_shoff, e_shentsize, index):
    (info,) = struct.unpack_from(
        "<I", image, e_shoff + index * e_shentsize + 44
    )
    return info


def _rel_target(image, e_shoff, e_shentsize, index):
    return _section_info(image, e_shoff, e_shentsize, index)


def section_bytes(image, section):
    return image[section["offset"]:section["offset"] + section["size"]]


def xdp_code(image):
    elf = parse_elf(image)
    by_name = {section["name"]: section for section in elf["sections"]}
    return section_bytes(image, by_name["xdp"])


def helper_calls(code):
    """Return the helper IDs of every call in xdp code."""
    found = []
    offset = 0
    while offset < len(code):
        opcode = code[offset]
        if opcode == BPF_OP_CALL:
            (imm,) = struct.unpack_from("<i", code, offset + 4)
            found.append(imm)
        if opcode == BPF_OP_LD_IMM64:
            offset += 16
        else:
            offset += 8
    return found


def test_helper_call_bytes_per_shape():
    for name, _source, _family, _entries, _kind, want in SHAPES:
        _raw, _adapted, image = built(name)
        calls = helper_calls(xdp_code(image))
        assert tuple(calls) == tuple(want), (
            "%s: expected helper calls %r, got %r" % (name, want, calls)
        )
    print("PASS helper call bytes for %d shapes" % len(SHAPES))


def test_no_foreign_helpers_per_shape():
    for name, _source, _family, _entries, _kind, want in SHAPES:
        _raw, _adapted, image = built(name)
        code = xdp_code(image)
        offset = 0
        while offset < len(code):
            opcode = code[offset]
            if opcode == BPF_OP_CALL:
                (imm,) = struct.unpack_from("<i", code, offset + 4)
                assert imm in (1, 2, 3), (
                    "%s: foreign helper id %d" % (name, imm)
                )
            assert opcode != 0x8D, "%s: pseudo-call present" % name
            if opcode == BPF_OP_LD_IMM64:
                offset += 16
            else:
                offset += 8
        assert helper_calls(code) == list(want), name
    print("PASS no foreign helpers in %d shapes" % len(SHAPES))


def test_btf_dims_per_shape():
    check_tools("bpftool")
    for name, _source, _family, entries, kind, _calls in SHAPES:
        assert map_facts(name) == {
            MAP_SYMBOL: (KIND_IDS[kind], 4, 8, entries)
        }, name
    print("PASS BTF dims for %d shapes" % len(SHAPES))


def test_kind_changes_only_the_map():
    # Programs of one shape have the same code for every kind of map,
    # and maps that differ in nothing but the type.
    kinds = {row[0]: row[4] for row in SHAPES}
    entries = {row[0]: row[3] for row in SHAPES}
    pairs = [
        ("rmw2", "pcpu_rmw2"),
        ("rmw3", "pcpu_rmw3"),
        ("rmw4", "pcpu_rmw4"),
        ("del1", "pcpu_del1"),
        ("del2", "pcpu_del2"),
        ("del3", "pcpu_del3"),
        ("del4", "pcpu_del4"),
        ("rmw2", "hash_rmw2"),
        ("rmw3", "hash_rmw3"),
        ("rmw4", "hash_rmw4"),
        ("rmw2", "lru_rmw2"),
        ("rmw3", "lru_rmw3"),
        ("rmw4", "lru_rmw4"),
    ]
    # Array-vs-hash delete pairs share code except the intended
    # status check: array probes expect -EINVAL (-22) while hash
    # probes expect success (0), so exactly the N jump-comparison
    # immediates differ (one per deletion). Array-vs-LRU pairs
    # share the same shape: LRU deletes succeed like hash ones,
    # and so do per-CPU-hash deletes.
    status_pairs = [
        ("del1", "hash_del1"),
        ("del2", "hash_del2"),
        ("del3", "hash_del3"),
        ("del4", "hash_del4"),
        ("del1", "lru_del1"),
        ("del2", "lru_del2"),
        ("del3", "lru_del3"),
        ("del4", "lru_del4"),
    ]
    for left_name, right_name in pairs:
        _raw, _adapted, left_image = built(left_name)
        _praw, _padapted, right_image = built(right_name)
        assert xdp_code(left_image) == xdp_code(right_image), (
            "%s/%s: kind tag changed code" % (left_name, right_name)
        )
    for left_name, right_name in status_pairs:
        _raw, _adapted, left_image = built(left_name)
        _praw, _padapted, right_image = built(right_name)
        left_code = xdp_code(left_image)
        right_code = xdp_code(right_image)
        assert len(left_code) == len(right_code), (
            left_name, right_name,
        )
        want = entries[left_name]
        assert left_code.count(b"\xea\xff\xff\xff") == want, (
            "%s: expected %d status immediates" % (left_name, want)
        )
        assert (
            left_code.replace(b"\xea\xff\xff\xff", b"\x00\x00\x00\x00")
            == right_code
        ), ("%s/%s: code differs beyond the status check"
            % (left_name, right_name))
    for left_name, right_name in pairs + status_pairs:
        left, = map_facts(left_name).values()
        right, = map_facts(right_name).values()
        assert left == (KIND_IDS[kinds[left_name]], *right[1:]), (
            left_name, right_name,
        )
        assert right[0] == KIND_IDS[kinds[right_name]], right_name
    print("PASS the kind changes only the map in %d pairs"
          % len(pairs + status_pairs))


def test_map_section_and_relocations_per_shape():
    # One map-address load per helper call; one code relocation
    # per load; the .maps section stays 32 zero bytes.
    want_loads = {
        "map": lambda entries: 2 * entries,
        "combined": lambda entries: 4,
        "delete": lambda entries: entries,
    }
    for name, _source, family, entries, _kind, _calls in SHAPES:
        _raw, adapted, image = built(name)
        loads = len(re.findall(r"call i64 inttoptr .*@mojobpf_map0", adapted))
        assert loads == want_loads[family](entries), (
            "%s: expected %d map loads, got %d"
            % (name, want_loads[family](entries), loads)
        )
        elf = parse_elf(image)
        by_name = {
            section["name"]: section for section in elf["sections"]
        }
        maps = section_bytes(image, by_name[".maps"])
        assert maps == b"\x00" * 32, "%s: .maps not zero" % name
        sym_names = [symbol["name"] for symbol in elf["symbols"]]
        assert MAP_SYMBOL in sym_names, name
        xdp_index = by_name["xdp"]["index"]
        xdp_relocs = [
            entry
            for entry in elf["relocations"]
            if entry["target"] == xdp_index
        ]
        assert len(xdp_relocs) == loads, (
            "%s: expected %d xdp relocations, got %d"
            % (name, loads, len(xdp_relocs))
        )
        for entry in xdp_relocs:
            assert entry["type"] == R_BPF_64_64, (name, entry)
    print("PASS map sections and relocations for %d shapes" % len(SHAPES))


def test_bpftool_accepts_btf_per_shape():
    check_tools("bpftool")
    for name, _source, _family, _entries, _kind, _calls in SHAPES:
        _raw, _adapted, image = built(name)
        workdir = tempfile.mkdtemp(prefix="mojo-genmaps-btf-")
        object_path = os.path.join(workdir, "shape.bpf.o")
        with open(object_path, "wb") as handle:
            handle.write(image)
        proc = run_step(
            ["bpftool", "btf", "dump", "file", object_path]
        )
        assert proc.returncode == 0, (
            "%s: bpftool btf dump failed:\n%s" % (name, proc.stderr)
        )
        assert "VAR '%s'" % MAP_SYMBOL in proc.stdout, (
            "%s: bpftool dump lacks the map VAR" % name
        )
        assert "DATASEC '.maps'" in proc.stdout, (
            "%s: bpftool dump lacks DATASEC '.maps'" % name
        )
    print("PASS bpftool accepts BTF for %d shapes" % len(SHAPES))


def test_object_layout_per_shape():
    for name, _source, _family, _entries, _kind, _calls in SHAPES:
        _raw, _adapted, image = built(name)
        elf = parse_elf(image)
        assert elf["type"] == ET_REL, "%s: not relocatable" % name
        assert elf["machine"] == EM_BPF, "%s: not EM_BPF" % name
        names = {section["name"] for section in elf["sections"]}
        for section in (".maps", ".BTF", "license", "xdp"):
            assert section in names, (name, section)
    print("PASS object layouts for %d shapes" % len(SHAPES))


def test_oob_key_refused():
    check_tools("mojo")
    source = os.path.join(COMPILE_DIR, "maps_oob_key.mojo")
    said = driver.refusal(source, driver.manifest(source, ("array", 4)))
    assert said.startswith("MBPF307 ") and "key 9 " in said, said
    print("PASS oob key refused with MBPF307")


def main():
    if not __debug__:
        print("REFUSED: must not run under python -O (asserts stripped)")
        return 2
    names = sorted(k for k in globals() if k.startswith("test_"))
    failures = 0
    for name in names:
        try:
            globals()[name]()
        except AssertionError as exc:
            print("FAIL %s: %s" % (name, exc))
            failures += 1
        except EnvironmentFailure as exc:
            print("ENVFAIL %s: %s" % (name, exc))
            failures += 1
    if failures:
        return 1
    print("generalized map structures: %d checks passed" % len(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
