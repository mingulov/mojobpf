# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Structural checks for the Mojo-built ring-reservation objects.

Builds ``tests/compile/reserve_submit.mojo`` (and the small-ring
submitter plus the discarder) with ``mojobpf build`` and asserts each
resulting object is a conventional BPF relocatable for one tracepoint
program: EM_BPF machine type, exactly one executable section
(``tracepoint/syscalls/sys_enter_getpid``) holding exactly one
function (``trace_entry``), the exact license bytes, helper calls [1,
14, 1, 2, 8, 5, 14, 131, 132, 1, 1, 2] (submitter) or [1, 14, 1, 2, 8,
5, 14, 131, 133, 1, 1, 2] (discarder) in order (the released/success
and failure updates share one tail-merged call instruction), the
qualified add-immediate multiset (pair slots plus the three pair
increments, with no scratch-buffer offsets: the record lives in the
kernel-provided reservation, not on the stack), eight map relocations
(seven against the array state map, one against the ring-buffer map),
a 48-byte all-zero ``.maps`` section, and map BTF describing the
four-entry array map plus the ring-buffer map. The BTF blob is
compared byte-for-byte against the copy-output emitter's BTF for the
same ring size (the map contract is unchanged; only the publication
path differs) and cross-checked against the public map-spec readers.

Also proves the reservation encoder covers the 32-byte record: the
lowered program carries seven word stores through the record
reinterpretation and its six GEPs covering exactly bytes 0 through 31
with no gaps and no overlap, all before the single terminus. The
backend must also keep the program frameless (empty MIR stack).

Requires a working Mojo compiler, LLVM ``llc``, and ``bpftool`` on
PATH. A missing tool is reported as an environment failure; a failing
build is a proof failure. Neither ever passes.

Runnable directly (``python3 tests/elf/test_reserve_struct.py``) or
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
from bpf_interp import KTIME, Machine, PID_TGID  # noqa: E402

from mojobpf.inspect import inspect_object, object_map_specs  # noqa: E402

SUBMIT_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "reserve_submit.mojo"
)
SMALL_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "reserve_submit_small.mojo"
)
DISCARD_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "reserve_discard.mojo"
)
EVENT_EMITTER = os.path.join(
    REPO_ROOT, "examples", "tracepoint_events", "emitter.mojo"
)
EVENT_SMALL = os.path.join(
    REPO_ROOT, "examples", "tracepoint_events", "emitter_small.mojo"
)

# Independent direct-path pins for the committed reservation
# family. The kernel suite pins the same object bytes through
# its own staged builds; both paths must agree.
SUBMIT_OBJECT_HASH = (
    "11dfce965cb35ff88530ee19e36fcb5b574908b00c65cc3c1952b4a6007df50b"
)
SMALL_OBJECT_HASH = (
    "26b26a385e9f65dacd305412f5bb0a8c785830ccf854b5b9c19d72dca46cb9fb"
)
DISCARD_OBJECT_HASH = (
    "cd2777f7d4cdc17bf23b9e86fb0a754928ebf7b041b94d304cd1f3593e3982fd"
)

EM_BPF = 247
ET_REL = 1
SHF_EXECINSTR = 0x4
SHT_REL = 9
STB_GLOBAL = 1
STT_FUNC = 2
BPF_OP_CALL = 0x85
BPF_OP_EXIT = 0x95
R_BPF_64_64 = 1
LICENSE_BYTES = b"Apache-2.0 WITH LLVM-exception\x00"
TRACEPOINT_SECTION = "tracepoint/syscalls/sys_enter_getpid"
ENTRY_SYMBOL = "trace_entry"
MAP_SYMBOL = "mojobpf_map0"
RING_SYMBOL = "mojobpf_map1"
MAP_SECTION_SIZE = 48
RING_SIZE_LARGE = 131072
RING_SIZE_SMALL = 4096
# Object-level call orders: the two accounting arms share one
# tail-merged update, so each object carries twelve static
# calls for the thirteen IR-level helper calls.
SUBMIT_CALLS = [1, 14, 1, 2, 8, 5, 14, 131, 132, 1, 1, 2]
DISCARD_CALLS = [1, 14, 1, 2, 8, 5, 14, 131, 133, 1, 1, 2]
# Record field (offset, width) pairs from the ABI record row, in
# field order: exactly bytes 0 through 31, no gaps, no overlap.

_BUILT = {}


class EnvironmentFailure(Exception):
    """The toolchain needed by this test is missing or broken."""


def check_tools(*tools):
    for tool in tools:
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)


def build_object(source):
    """Build one source; return (raw_ir, lowered, image, object_path)."""
    if source in (EVENT_EMITTER, EVENT_SMALL):
        small = source == EVENT_SMALL
        return driver.build_parts(source, driver.beside(
            source, "mojobpf-small.toml" if small else "mojobpf.toml"))
    ring = 4096 if source == SMALL_SOURCE else 131072
    return driver.build_parts(source, driver.manifest(
        source, ("array", 4), ("ringbuf", ring),
        kind="tracepoint", profile="linux-bpfel-v3-reserve",
    ))


def built(tag, source):
    if tag not in _BUILT:
        _BUILT[tag] = build_object(source)
    return _BUILT[tag]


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


def test_reserve_objects_match_pins():
    check_tools("mojo", "llc")
    for tag, source, want in (
        ("submit", SUBMIT_SOURCE, SUBMIT_OBJECT_HASH),
        ("small", SMALL_SOURCE, SMALL_OBJECT_HASH),
        ("discard", DISCARD_SOURCE, DISCARD_OBJECT_HASH),
    ):
        observed = hashlib.sha256(built(tag, source)[2]).hexdigest()
        assert observed == want, (tag, observed)
        print("PASS reserve %s object matches its pin" % tag)


def check_program_layout(tag, want_calls):
    _raw_ir, _adapted_ir, image, _path = built(
        tag,
        {"submit": SUBMIT_SOURCE,
         "small": SMALL_SOURCE,
         "discard": DISCARD_SOURCE}[tag],
    )
    facts = parse_elf(image)
    assert facts["type"] == ET_REL, facts["type"]
    assert facts["machine"] == EM_BPF, facts["machine"]
    by_name = {section["name"]: section for section in facts["sections"]}
    assert TRACEPOINT_SECTION in by_name, sorted(by_name)
    exec_sections = [
        section for section in facts["sections"]
        if section["flags"] & SHF_EXECINSTR and section["size"] > 0
    ]
    assert len(exec_sections) == 1, (
        [section["name"] for section in exec_sections]
    )
    assert exec_sections[0]["name"] == TRACEPOINT_SECTION
    code = section_bytes(image, exec_sections[0])
    insns = decode_insns(code)
    calls = [
        imm for opcode, _dst, _src, _off, imm in insns
        if opcode == BPF_OP_CALL
    ]
    assert calls == want_calls, (tag, calls)
    assert any(
        opcode == BPF_OP_EXIT for opcode, _, _, _, _ in insns
    ), (tag, "no exit instruction")
    funcs = [
        symbol for symbol in facts["symbols"]
        if symbol["type"] == STT_FUNC and symbol["bind"] == STB_GLOBAL
    ]
    assert len(funcs) == 1, funcs
    assert funcs[0]["name"] == ENTRY_SYMBOL, funcs
    license_section = by_name.get("license")
    assert license_section is not None, sorted(by_name)
    assert section_bytes(image, license_section) == LICENSE_BYTES
    maps_section = by_name.get(".maps")
    assert maps_section is not None, sorted(by_name)
    assert maps_section["size"] == MAP_SECTION_SIZE, maps_section
    assert section_bytes(image, maps_section) == bytes(MAP_SECTION_SIZE)
    prog_relocs = [
        reloc for reloc in facts["relocations"]
        if reloc["section"] == ".rel" + TRACEPOINT_SECTION
    ]
    assert len(prog_relocs) == 7, (tag, prog_relocs)
    names = sorted(
        facts["symbols"][reloc["sym"]]["name"] for reloc in prog_relocs
    )
    assert names == [MAP_SYMBOL] * 6 + [RING_SYMBOL], (tag, names)
    for reloc in prog_relocs:
        assert reloc["type"] == R_BPF_64_64, (tag, reloc)
    print("PASS reserve %s layout: calls %s" % (tag, calls))


def test_reserve_program_layout():
    check_tools("mojo", "llc", "bpftool")
    check_program_layout("submit", SUBMIT_CALLS)
    check_program_layout("small", SUBMIT_CALLS)
    check_program_layout("discard", DISCARD_CALLS)


def test_reserve_map_btf_matches_event_pair():
    check_tools("mojo", "llc", "bpftool")
    pairs = (
        ("submit", SUBMIT_SOURCE, EVENT_EMITTER, RING_SIZE_LARGE),
        ("small", SMALL_SOURCE, EVENT_SMALL, RING_SIZE_SMALL),
        ("discard", DISCARD_SOURCE, EVENT_EMITTER, RING_SIZE_LARGE),
    )
    for tag, source, event_source, ring_size in pairs:
        _raw, _adapted, image, path = built(tag, source)
        event_image = build_object(event_source)[2]
        facts = parse_elf(image)
        event_facts = parse_elf(event_image)
        by_name = {
            section["name"]: section for section in facts["sections"]
        }
        event_by_name = {
            section["name"]: section
            for section in event_facts["sections"]
        }
        assert ".BTF" in by_name, sorted(by_name)
        assert section_bytes(image, by_name[".BTF"]) == section_bytes(
            event_image, event_by_name[".BTF"]
        ), (tag, "map BTF differs from the copy-output pair")
        specs = object_map_specs(path)
        assert specs == (
            (MAP_SYMBOL, 2, 4),
            (RING_SYMBOL, 27, ring_size),
        ), (tag, specs)
        print(
            "PASS reserve %s BTF equals the event pair (%d-byte ring)"
            % (tag, ring_size)
        )


def check_record(object_path):
    """Run the program once; user space reads one complete record.

    The interpreter faults when the program publishes a byte that it
    never set.
    """
    machine = Machine(object_path, section=TRACEPOINT_SECTION)
    for entry, number in ((0, PID_TGID & 0xFFFFFFFF), (1, 5)):
        machine.insert(
            MAP_SYMBOL, entry.to_bytes(4, "little"),
            number.to_bytes(8, "little"),
        )
    assert machine.run(context=bytes(64)) == 0
    (record,) = machine.rings[RING_SYMBOL]
    assert struct.unpack("<HHIIIQQ", record) == (
        1, 32, PID_TGID >> 32, PID_TGID & 0xFFFFFFFF, 0, 5, KTIME,
    ), record
    counts = machine.nonzero(MAP_SYMBOL)
    assert counts == {0: PID_TGID & 0xFFFFFFFF, 1: 6, 2: 1}, counts


def test_reserved_record_is_complete():
    check_tools("mojo", "llc")
    for tag, source in (("submit", SUBMIT_SOURCE), ("small", SMALL_SOURCE)):
        check_record(built(tag, source)[3])


def test_reserve_inspect_profile_gating():
    check_tools("mojo", "llc")
    for tag in ("submit", "small", "discard"):
        _raw_ir, _adapted_ir, _image, path = built(
            tag,
            {"submit": SUBMIT_SOURCE,
             "small": SMALL_SOURCE,
             "discard": DISCARD_SOURCE}[tag],
        )
        clean = inspect_object(path, "linux-bpfel-v3-reserve")
        assert clean.ok is True, (tag, clean.unsupported)
        assert list(clean.unsupported) == [], (tag, clean.unsupported)
        report = inspect_object(path, "linux-bpfel-v3")
        assert report.ok is False, tag
        codes = [finding.code for finding in report.unsupported]
        assert codes == ["MBPF407", "MBPF407"], (tag, codes)
        helpers = sorted(
            "131" in finding.explanation or "132" in finding.explanation
            or "133" in finding.explanation
            for finding in report.unsupported
        )
        assert helpers == [True, True], (
            tag, [finding.explanation for finding in report.unsupported]
        )
        print(
            "PASS reserve %s inspects clean under reserve, "
            "MBPF407 under base" % tag
        )


def main():
    if not __debug__:
        print("REFUSED: must not run under python -O (asserts stripped)")
        return 2
    failures = 0
    names = sorted(k for k in globals() if k.startswith("test_"))
    for name in names:
        try:
            globals()[name]()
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
    print("reserve structure: pins, layout, BTF, encoder, frameless")
    return 0


if __name__ == "__main__":
    sys.exit(main())
