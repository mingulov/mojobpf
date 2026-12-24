# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Structural checks for the Mojo-built socket/tc classifier objects.

Builds ``examples/socket_classifier/socket.mojo`` and
``examples/tc_classifier/tc.mojo`` with ``mojobpf build`` and asserts
each resulting object is a conventional mapless BPF relocatable for
one program: EM_BPF machine type, exactly one executable section
(``socket`` / ``classifier``) holding exactly one function
(``socket_entry`` / ``tc_entry``), the exact license bytes, no call
instructions, no code relocations, no undefined symbols, and no map or
BTF sections.

Profile gating is pinned in both directions: each object verifies
under ``linux-bpfel-v3-net`` and is refused with ``MBPF406`` under
every other registered profile.

Requires a working Mojo compiler and LLVM ``llc`` on PATH. A missing
tool is reported as an environment failure; a failing build is a proof
failure. Neither ever passes.

Runnable directly (``python3 tests/elf/test_net_struct.py``) or under
any ``test_``-style runner. Standard library only.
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

from mojobpf.inspect import verify_object  # noqa: E402
from mojobpf.manifest import SUPPORTED_PROFILE_IDS  # noqa: E402

SOCKET_SOURCE = os.path.join(
    REPO_ROOT, "examples", "socket_classifier", "socket.mojo"
)
TC_SOURCE = os.path.join(
    REPO_ROOT, "examples", "tc_classifier", "tc.mojo"
)
STORE_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "tc_store.mojo"
)
LOADMAP_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "tc_loadmap.mojo"
)

# Independent direct-path pins for the committed classifiers,
# observed from genuine pipeline builds whose layout and profile
# gating the suites below prove.
SOCKET_OBJECT_HASH = (
    "91280a3185383fe983e22dbe113b40cb31e5b55436f7a67209539b7f1be9ee1c"
)
TC_OBJECT_HASH = (
    "19d605af318d1200d12dc7861c36720006f0e86afbfc01162efe891df5241a34"
)
STORE_OBJECT_HASH = (
    "dcaf80fb7fc78252b64f37bcac28949778f125b27e67aa8cae3d895e62d84db7"
)

EM_BPF = 247
ET_REL = 1
SHF_EXECINSTR = 0x4
SHN_UNDEF = 0
STB_GLOBAL = 1
STT_FUNC = 2
BPF_OP_CALL = 0x85
BPF_OP_EXIT = 0x95
LICENSE_BYTES = b"Apache-2.0 WITH LLVM-exception\x00"
NET_PROFILE = "linux-bpfel-v3-net"

PROGRAMS = (
    (SOCKET_SOURCE, "socket", "socket_entry", "socket", "skb", [26]),
    (TC_SOURCE, "tc", "tc_entry", "classifier", "classifier", []),
    (STORE_SOURCE, "store", "tc_entry", "classifier", "skb", [9]),
)


class EnvironmentFailure(Exception):
    """The toolchain needed by this test is missing or broken."""


def check_tools(*tools):
    for tool in tools:
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)


def build_object(source):
    """Build one source; return (raw_ir, lowered, image, object_path)."""
    if source in (STORE_SOURCE, LOADMAP_SOURCE):
        maps = [("array", 2)] if source == LOADMAP_SOURCE else []
        text = driver.manifest(
            source, *maps, kind="tc", profile="linux-bpfel-v3-net"
        )
    else:
        text = driver.beside(source)
    return driver.build_parts(source, text)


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
        (
            sh_name, sh_type, sh_flags, _addr,
            sh_offset, sh_size, _link, sh_info,
        ) = struct.unpack_from("<IIQQQQII", image, off)
        sections.append(
            {
                "index": index,
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "offset": sh_offset,
                "size": sh_size,
                "info": sh_info,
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
        if section["type"] != 9:  # SHT_REL
            continue
        count = section["size"] // 16
        for ordinal in range(count):
            off = section["offset"] + ordinal * 16
            (r_offset, r_info) = struct.unpack_from("<QQ", image, off)
            relocations.append(
                {
                    "section": section["name"],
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


def program_checks(image, label, section, entry, calls_want):
    """Shared layout assertions for one mapless net program."""
    elf = parse_elf(image)
    assert elf["type"] == ET_REL, "object must be relocatable"
    assert elf["machine"] == EM_BPF, "object must target EM_BPF"
    by_name = {s["name"]: s for s in elf["sections"]}
    for required in (section, "license"):
        assert required in by_name, "missing %s section" % required
    for absent in (".maps", ".BTF"):
        assert absent not in by_name, (
            "mapless object must not carry %s" % absent
        )
    executable = [
        s["name"] for s in elf["sections"]
        if s["flags"] & SHF_EXECINSTR and s["size"] > 0
    ]
    assert executable == [section], (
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
        (entry, STB_GLOBAL)
    ], "one global function expected: %r" % (funcs,)
    undefined = [
        s["name"] for s in elf["symbols"]
        if s["shndx"] == SHN_UNDEF and s["name"]
    ]
    assert undefined == [], "no undefined symbols expected: %r" % undefined
    for rel_section in elf["sections"]:
        if rel_section["type"] in (9, 4):  # SHT_REL, SHT_RELA
            assert rel_section["info"] != by_name[section]["index"], (
                "%s relocates the program section" % rel_section["name"]
            )
    code = section_bytes(image, by_name[section])
    assert len(code) > 0, "program section must be nonempty"
    insns = decode_insns(code)
    calls = [
        imm for opcode, _, _, _, imm in insns if opcode == BPF_OP_CALL
    ]
    assert calls == calls_want, (
        "helper calls %r expected, got %r" % (calls_want, calls)
    )
    assert insns[-1][0] == BPF_OP_EXIT, "program must end in exit"


def test_net_object_hashes_pinned():
    check_tools("mojo", "llc")
    for source, want in (
        (SOCKET_SOURCE, SOCKET_OBJECT_HASH),
        (TC_SOURCE, TC_OBJECT_HASH),
        (STORE_SOURCE, STORE_OBJECT_HASH),
    ):
        observed = hashlib.sha256(build_object(source)[2]).hexdigest()
        assert observed == want, (
            "%s object mismatch: observed %s expected %s"
            % (source, observed, want)
        )
    print("PASS net objects match their pins")


def test_net_program_layout():
    check_tools("mojo", "llc")
    for source, label, entry, section, _mode, calls in PROGRAMS:
        _, _, image, _ = build_object(source)
        program_checks(image, label, section, entry, calls)
        print(
            "PASS %s layout: one %s function, calls %r"
            % (label, entry, calls)
        )


def test_net_profile_gating():
    check_tools("mojo", "llc")
    for source, label, entry, section, _mode, _calls in PROGRAMS:
        _, _, _, object_path = build_object(source)
        report = verify_object(
            object_path,
            NET_PROFILE,
            "Apache-2.0 WITH LLVM-exception",
            "Apache-2.0 WITH LLVM-exception",
        )
        assert report.ok, (
            "%s object must verify under the net profile: %r"
            % (label, [d.code for d in report.unsupported])
        )
        for profile in SUPPORTED_PROFILE_IDS:
            if profile == NET_PROFILE:
                continue
            refused = verify_object(
                object_path,
                profile,
                "Apache-2.0 WITH LLVM-exception",
                "Apache-2.0 WITH LLVM-exception",
            )
            assert refused.ok is False, (label, profile)
            codes = [d.code for d in refused.unsupported]
            assert "MBPF406" in codes, (label, profile, codes)
        print("PASS %s object gated to the net profile" % label)


def main():
    if not __debug__:
        print("REFUSED: must not run under python -O (asserts stripped)")
        return 2
    try:
        check_tools("mojo", "llc")
    except EnvironmentFailure as exc:
        print("ENVIRONMENT FAILURE: %s" % exc)
        return 3
    for path in (SOCKET_SOURCE, TC_SOURCE):
        if not os.path.isfile(path):
            print("ENVIRONMENT FAILURE: missing source %s" % path)
            return 3
    failures = 0
    for name in (
        "test_net_object_hashes_pinned",
        "test_net_program_layout",
        "test_net_profile_gating",
    ):
        try:
            globals()[name]()
        except EnvironmentFailure as exc:
            print("ENVIRONMENT FAILURE in %s: %s" % (name, exc))
            return 3
        except AssertionError as exc:
            print("FAIL %s: %s" % (name, exc))
            failures += 1
    if failures:
        print("net struct: %d failures" % failures)
        return 1
    print("net struct: 4 checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
