# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Structural checks for the Mojo-built subprogram-call objects.

Builds ``examples/subprog_call/decision.mojo`` (callee defined first)
and ``tests/compile/subprog_entry_first.mojo`` (entrypoint defined
first) with ``mojobpf build`` and asserts each resulting object is a
conventional BPF relocatable for one XDP program with one static
subprogram: EM_BPF machine type, exactly two executable sections
(``.text`` holding the 40-byte callee, ``xdp`` holding the 72-byte
entrypoint), the exact license bytes, exactly one static call (opcode
``0x85`` with source register 1 and immediate ``-1``) plus one
relocation of type ``R_BPF_64_32`` against the callee symbol, and no
map or BTF sections (the call shape rides the classifier path).

Also proves the profile gate at the object layer: the objects inspect
clean under ``linux-bpfel-v3-subprog`` (with the subprogram
observations recorded) and are refused under the base profile with
MBPF406 (``.text``) plus MBPF407 (the static call), so a call program
can never reach the kernel through a profile that does not admit the
shape.

Requires a working Mojo compiler and LLVM ``llc`` on PATH. A missing
tool is reported as an environment failure; a failing build is a proof
failure. Neither ever passes.

Runnable directly (``python3 tests/elf/test_subprog_struct.py``) or
under any ``test_``-style runner. Standard library only.
"""

import hashlib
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

from mojobpf.inspect import inspect_object  # noqa: E402

DECISION_SOURCE = os.path.join(
    REPO_ROOT, "examples", "subprog_call", "decision.mojo"
)
ENTRY_FIRST_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "subprog_entry_first.mojo"
)

BASE_PROFILE = "linux-bpfel-v3"
SUBPROG_PROFILE = "linux-bpfel-v3-subprog"

# Independent direct-path pins for the committed call family. The
# kernel suite pins the same object bytes through its own staged
# builds; both paths must agree.
DECISION_OBJECT_HASH = (
    "6bc42a7e1cbd90befb7f01a2a4a2a4d0442561792f46248cce9afb3e404b8b56"
)
ENTRY_FIRST_OBJECT_HASH = (
    "c62683ac82ac5f62cf704f9e921855d218459e663bff1a504b2b887d1d583115"
)

EM_BPF = 247
ET_REL = 1
SHF_EXECINSTR = 0x4
SHT_REL = 9
STB_GLOBAL = 1
STT_FUNC = 2
BPF_OP_CALL = 0x85
BPF_OP_EXIT = 0x95
R_BPF_64_32 = 10
LICENSE_BYTES = b"Apache-2.0 WITH LLVM-exception\x00"
TEXT_SIZE = 40
XDP_SIZE = 72
CALL_OFFSET = 0x38

_BUILT = {}


class EnvironmentFailure(Exception):
    """The toolchain needed by this test is missing or broken."""


def run_step(argv, timeout=600):
    return subprocess.run(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def check_tools(*tools):
    for tool in tools:
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)


def build_object(source):
    """Build one source; return (raw_ir, lowered, image, object_path)."""
    return driver.build_parts(
        source, driver.manifest(source, profile=SUBPROG_PROFILE)
    )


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
            (st_name, st_info, _other, st_shndx, _v, st_size) = (
                struct.unpack_from("<IBBHQQ", image, off)
            )
            end = strblob.index(b"\x00", st_name)
            symbols.append(
                {
                    "ordinal": ordinal,
                    "name": strblob[st_name:end].decode("ascii"),
                    "bind": st_info >> 4,
                    "type": st_info & 0xF,
                    "shndx": st_shndx,
                    "size": st_size,
                }
            )
    relocations = []
    for section in sections:
        if section["type"] != SHT_REL:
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


def _check_hash(tag, source, want):
    check_tools("mojo", "llc")
    observed = hashlib.sha256(built(tag, source)[2]).hexdigest()
    assert observed == want, (tag, observed)


def test_decision_hash():
    _check_hash("decision", DECISION_SOURCE, DECISION_OBJECT_HASH)


def test_entry_first_hash():
    _check_hash("entry_first", ENTRY_FIRST_SOURCE, ENTRY_FIRST_OBJECT_HASH)


def _check_shape(tag, source, callee, entry_section="xdp"):
    check_tools("mojo", "llc")
    _raw, _adapted, image, _path = built(tag, source)
    elf = parse_elf(image)
    assert elf["type"] == ET_REL, tag
    assert elf["machine"] == EM_BPF, tag
    by_name = {s["name"]: s for s in elf["sections"]}
    executable = sorted(
        s["name"]
        for s in elf["sections"]
        if s["flags"] & SHF_EXECINSTR and s["size"] > 0
    )
    assert executable == [".text", entry_section], (tag, executable)
    assert by_name[".text"]["size"] == TEXT_SIZE, tag
    assert by_name[entry_section]["size"] == XDP_SIZE, tag
    assert by_name["license"]["size"] == len(LICENSE_BYTES), tag
    blob = image[
        by_name["license"]["offset"]:
        by_name["license"]["offset"] + by_name["license"]["size"]
    ]
    assert blob == LICENSE_BYTES, tag
    funcs = {
        sym["name"]: sym
        for sym in elf["symbols"]
        if sym["type"] == STT_FUNC and sym["bind"] == STB_GLOBAL
    }
    assert sorted(funcs) == sorted(["xdp_entry", callee]), (
        tag,
        sorted(funcs),
    )
    assert funcs[callee]["size"] == TEXT_SIZE, tag
    assert funcs["xdp_entry"]["size"] == XDP_SIZE, tag
    assert funcs[callee]["shndx"] == by_name[".text"]["index"], tag
    assert funcs["xdp_entry"]["shndx"] == (
        by_name[entry_section]["index"]
    ), tag
    for name in by_name:
        assert "maps" not in name and "BTF" not in name, (tag, name)
    return elf, image


def test_decision_elf_shape():
    _check_shape("decision", DECISION_SOURCE, "decide")


def test_entry_first_elf_shape():
    _check_shape("entry_first", ENTRY_FIRST_SOURCE, "classify")


def _check_call_encoding(tag, source, callee):
    check_tools("mojo", "llc")
    elf, image = _check_shape(tag, source, callee)
    by_name = {s["name"]: s for s in elf["sections"]}
    text = by_name[".text"]
    code = image[text["offset"]:text["offset"] + text["size"]]
    assert len(code) == TEXT_SIZE, tag
    assert BPF_OP_CALL.to_bytes(1, "little") not in (
        code[0::8]
    ), (tag, "callee must carry no call")
    assert code[-8] == BPF_OP_EXIT, tag
    xdp = by_name["xdp"]
    body = image[xdp["offset"]:xdp["offset"] + xdp["size"]]
    calls = [
        off
        for off in range(0, len(body), 8)
        if body[off] == BPF_OP_CALL
    ]
    assert calls == [CALL_OFFSET], (tag, calls)
    src = (body[CALL_OFFSET + 1] >> 4) & 0xF
    (imm,) = struct.unpack_from("<i", body, CALL_OFFSET + 4)
    assert src == 1, (tag, src)
    assert imm == -1, (tag, imm)
    assert body[-8] == BPF_OP_EXIT, tag
    rels = [
        rel
        for rel in elf["relocations"]
        if rel["section"] == ".relxdp"
    ]
    assert len(rels) == 1, (tag, rels)
    assert rels[0]["offset"] == CALL_OFFSET, (tag, rels)
    assert rels[0]["type"] == R_BPF_64_32, (tag, rels)
    target = elf["symbols"][rels[0]["sym"]]
    assert target["name"] == callee, (tag, target)


def test_two_call_sites():
    # Two static calls of the same function: one R_BPF_64_32 relocation
    # against decide for each, and the object inspects clean.
    check_tools("mojo", "llc")
    lowered = built("decision", DECISION_SOURCE)[1]
    (call,) = re.findall(r"(?m)^ .* call i64 @decide\(.*$", lowered)
    object_path = driver.build_edited(
        DECISION_SOURCE, tempfile.mkdtemp(prefix="mojo-subprog-twosite-"),
        "twosite", driver.beside(DECISION_SOURCE),
        [(call, re.sub(r"%\S+ =", "%second =", call, count=1) + "\n" + call)],
    )
    with open(object_path, "rb") as handle:
        image = handle.read()
    elf = parse_elf(image)
    by_name = {section["name"]: section for section in elf["sections"]}
    body = image[
        by_name["xdp"]["offset"]:
        by_name["xdp"]["offset"] + by_name["xdp"]["size"]
    ]
    calls = [
        off
        for off in range(0, len(body), 8)
        if body[off] == BPF_OP_CALL
    ]
    assert len(calls) == 2, calls
    for off in calls:
        src = (body[off + 1] >> 4) & 0xF
        (imm,) = struct.unpack_from("<i", body, off + 4)
        assert (src, imm) == (1, -1), (off, src, imm)
    rels = [
        rel
        for rel in elf["relocations"]
        if rel["section"] == ".relxdp"
    ]
    assert len(rels) == 2, rels
    assert sorted(rel["offset"] for rel in rels) == calls, rels
    for rel in rels:
        assert rel["type"] == R_BPF_64_32, rels
        assert elf["symbols"][rel["sym"]]["name"] == "decide", rels
    report = inspect_object(object_path, SUBPROG_PROFILE)
    assert report.ok, (
        report.structural + report.unsupported + report.license
    )
    notes = [item.explanation for item in report.observations]
    assert any("call instructions: 2" in note for note in notes), notes
    assert any("subprogram calls: 2" in note for note in notes), notes


def test_decision_call_encoding():
    _check_call_encoding("decision", DECISION_SOURCE, "decide")


def test_entry_first_call_encoding():
    _check_call_encoding("entry_first", ENTRY_FIRST_SOURCE, "classify")


def _check_profile_gating(tag, source):
    check_tools("mojo", "llc")
    _raw, _adapted, _image, object_path = built(tag, source)
    report = inspect_object(object_path, SUBPROG_PROFILE)
    assert report.ok, (
        tag,
        report.structural + report.unsupported + report.license,
    )
    notes = [item.explanation for item in report.observations]
    assert any("call instructions: 1" in note for note in notes), notes
    assert any("subprogram calls: 1" in note for note in notes), notes
    assert any(
        "subprogram section .text holds %d bytes" % TEXT_SIZE in note
        for note in notes
    ), notes
    report = inspect_object(object_path, BASE_PROFILE)
    assert not report.ok, tag
    codes = sorted(item.code for item in report.unsupported)
    assert codes == ["MBPF406", "MBPF407"], (tag, codes)


def test_decision_profile_gating():
    _check_profile_gating("decision", DECISION_SOURCE)


def test_entry_first_profile_gating():
    _check_profile_gating("entry_first", ENTRY_FIRST_SOURCE)


def test_renamed_entry_calls_refused():
    # A call object whose entry section is renamed to the
    # allowed tracepoint section must be refused under the
    # subprog profile: static calls require an XDP entry.
    check_tools("mojo", "llc", "llvm-objcopy")
    _raw, _adapted, _image, object_path = built(
        "decision", DECISION_SOURCE
    )
    renamed = os.path.join(
        os.path.dirname(object_path), "renamed.o"
    )
    proc = run_step(
        [
            "llvm-objcopy",
            "--rename-section",
            "xdp=tracepoint/syscalls/sys_enter_getpid",
            object_path,
            renamed,
        ]
    )
    assert proc.returncode == 0, proc.stderr[-1000:]
    report = inspect_object(renamed, SUBPROG_PROFILE)
    assert not report.ok, "renamed entry must not inspect clean"
    codes = [item.code for item in report.unsupported]
    assert codes == ["MBPF407"], codes
    assert any(
        "XDP entry section" in item.explanation
        for item in report.unsupported
    ), [item.explanation for item in report.unsupported]
    control = inspect_object(object_path, SUBPROG_PROFILE)
    assert control.ok, (
        control.structural + control.unsupported + control.license
    )
    # The refusal is conditional on static calls: a call-free
    # classifier keeps inspecting clean under the subprog profile.
    plain_source = os.path.join(
        REPO_ROOT, "examples", "xdp_pass", "xdp_pass.mojo"
    )
    _raw, _adapted, _image, plain_path = build_object(plain_source)
    plain = inspect_object(plain_path, SUBPROG_PROFILE)
    assert plain.ok, (
        plain.structural + plain.unsupported + plain.license
    )
    notes = [item.explanation for item in plain.observations]
    assert not any(
        "subprogram calls:" in note for note in notes
    ), notes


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
    print("subprogram structure: both orders pinned")
    return 0


if __name__ == "__main__":
    sys.exit(main())
