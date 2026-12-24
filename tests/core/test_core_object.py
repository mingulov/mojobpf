# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Structural checks for the Mojo-built CO-RE relocation probe.

Builds ``tests/core/core_read.mojo`` with ``mojobpf build`` under the
CO-RE profile and asserts that the object is a conventional BPF
relocatable: EM_BPF, one ``xdp`` section, the exact license bytes,
exactly one helper call (the lookup), a 32-byte zero ``.maps`` section,
map BTF for one array entry of 4096 bytes, ``.BTF.ext`` records for one
``task_struct.pid`` byte-offset access and one ``task_struct.scx``
existence check, and a conditional branch on the existence result whose
arm folds ``0x10000`` into the observation word.

The relocation content is resolved with the independent reader
(``tests/core/btfext_reader.py``, which shares no code with the product
parser) and cross-checked against ``bpftool btf dump``. The loader's
load transcript carries no per-relocation lines, so the in-kernel proof
(``tests/kernel/test_core_layouts.py``) is the observed word, not a
transcript comparison. The reader's isolation (standard library only,
no product or test imports) is asserted here, in a fresh subprocess.

Also proves ``verify_object`` accepts the object under the CO-RE profile
while the base profile refuses its ``.BTF.ext`` with ``MBPF407``, and
that the CO-RE profile refuses hostile ``.BTF.ext`` content (an
unsupported kind, zero records, a corrupt magic, a relocated instruction
offset, a trailing relocation group, a truncated record) with distinct
diagnostics. The reader proves the trailing and truncation cases from
its side, and refuses unterminated strings and negative member indices.

Requires a working Mojo compiler, ``mojobpf-lower``, LLVM ``llc`` and
``bpftool``. A missing tool is an environment failure; a failing step is
a proof failure. Neither ever passes.

Runnable directly (``python3 tests/core/test_core_object.py``) or
under any ``test_``-style runner. Standard library only.
"""

import importlib.util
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
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))
sys.path.insert(0, os.path.join(REPO_ROOT, "tests", "harness"))

import driver  # noqa: E402
from mojobpf.inspect import verify_object  # noqa: E402

CORE_SOURCE = os.path.join(REPO_ROOT, "tests", "core", "core_read.mojo")
READER_SOURCE = os.path.join(
    REPO_ROOT, "tests", "core", "btfext_reader.py"
)
EM_BPF = 247
BPF_OP_CALL = 0x85
LICENSE_BYTES = b"Apache-2.0 WITH LLVM-exception\x00"
MAP_SECTION_SIZE = 32
CORE_PROFILE = "linux-bpfel-v3-core"
BASE_PROFILE = "linux-bpfel-v3"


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


def build_core_object(workdir):
    """Return the object of the probe, copied into ``workdir``."""
    _raw, _lowered, data, _path = driver.build_parts(
        CORE_SOURCE, driver.manifest(
            CORE_SOURCE, ("array", 1, "bytes4096"), profile=CORE_PROFILE
        )
    )
    obj_path = os.path.join(workdir, "core.bpf.o")
    with open(obj_path, "wb") as handle:
        handle.write(data)
    return obj_path


def load_reader():
    spec = importlib.util.spec_from_file_location(
        "core_btfext_reader", READER_SOURCE
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_sections(data):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise AssertionError("not an ELF file")
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise AssertionError("not a 64-bit little-endian ELF")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine != EM_BPF:
        raise AssertionError("machine %d, expected EM_BPF" % machine)
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    headers = []
    for index in range(shnum):
        base = shoff + index * shentsize
        fields = struct.unpack_from("<IIQQQQIIQQ", data, base)
        headers.append(fields)
    strtab = headers[shstrndx]
    sections = {}
    for fields in headers:
        end = data.index(b"\0", strtab[4] + fields[0])
        name = data[strtab[4] + fields[0] : end].decode("ascii")
        sections[name] = bytes(data[fields[4] : fields[4] + fields[5]])
    return sections


def test_reader_isolation():
    with open(READER_SOURCE, "r", encoding="utf-8") as handle:
        source = handle.read()
    imports = []
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith("import ") or stripped.startswith(
            "from "
        ):
            imports.append(stripped)
    assert sorted(imports) == ["import struct", "import sys"], imports
    probe = (
        "import sys; sys.path.insert(0, %r); "
        "import btfext_reader as _r; "
        "mods = sorted(m for m in sys.modules "
        "if m.split('.')[0] in "
        "('mojobpf', 'audit', 'build', 'inspect', 'test')); "
        "print('LEAKED:' + ','.join(mods) if mods else 'ISOLATED')"
        % os.path.dirname(READER_SOURCE)
    )
    proc = run_step([sys.executable, "-c", probe])
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ISOLATED", proc.stdout
    print("PASS reader isolation (stdlib only, no product imports)")


def test_core_object_structure():
    check_tools("mojo", "llc", "bpftool")
    workdir = tempfile.mkdtemp(prefix="core-object-")
    try:
        obj_path = build_core_object(workdir)
        with open(obj_path, "rb") as handle:
            data = handle.read()
        sections = read_sections(data)
        assert "xdp" in sections, sorted(sections)
        assert sections["license"] == LICENSE_BYTES
        assert len(sections[".maps"]) == MAP_SECTION_SIZE
        assert sections[".maps"] == bytes(MAP_SECTION_SIZE)
        assert ".BTF" in sections and ".BTF.ext" in sections
        code = sections["xdp"]
        insns = [
            struct.unpack_from("<BBhi", code, offset)
            for offset in range(0, len(code), 8)
        ]
        calls = [imm for op, _, _, imm in insns if op == BPF_OP_CALL]
        assert calls == [1], calls
        read_at, exists_at = [
            item["insn_off"] // 8
            for item in load_reader().read_relocations(data)["relocations"]
        ]
        # The loader rewrites the offset of the 32-bit load, which holds the
        # local offset of pid, and the 0 or 1 of the existence check.
        assert (insns[read_at][0], insns[read_at][2]) == (0x61, 32), insns
        assert insns[exists_at][0] in (0xB4, 0xB7), insns
        assert insns[exists_at][3] == 1, insns
        # The guard: the 64-bit null check on the lookup result and the
        # 32-bit test of the existence result, which skips the OR of the
        # exists arm and nothing else. An unguarded probe fails here.
        jumps = [
            (index, op, skip) for index, (op, _, skip, _) in enumerate(insns)
            if (op & 0x07) in (0x05, 0x06) and op not in (0x05, 0x85, 0x95)
        ]
        assert [op for _, op, _ in jumps] == [0x15, 0x16], jumps
        guard_at, _, skip = jumps[1]
        assert guard_at > exists_at and skip == 1, (jumps, exists_at)
        assert insns[guard_at + 1][0] == 0x44, insns
        assert insns[guard_at + 1][3] == 0x10000, insns
        assert insns[-1][0] == 0x95, insns
        print("PASS core object structure")
    finally:
        shutil.rmtree(workdir)


def test_core_relocations_independent():
    check_tools("mojo", "llc", "bpftool")
    workdir = tempfile.mkdtemp(prefix="core-relocs-")
    try:
        obj_path = build_core_object(workdir)
        reader = load_reader()
        with open(obj_path, "rb") as handle:
            result = reader.read_relocations(handle.read())
        relocs = result["relocations"]
        assert len(relocs) == 2, relocs
        first, second = relocs
        assert first["section"] == "xdp", first
        assert first["type"] == "task_struct", first
        assert (first["kind"], first["kind_name"]) == (
            0, "FIELD_BYTE_OFFSET",
        ), first
        assert first["access"] == "0:1", first
        assert first["member"] == "pid", first
        assert first["local_byte_offset"] == 32, first
        assert first["local_size"] == 4, first
        assert second["section"] == "xdp", second
        assert second["type"] == "task_struct", second
        assert (second["kind"], second["kind_name"]) == (
            2, "FIELD_EXISTS",
        ), second
        assert second["access"] == "0:4", second
        assert second["member"] == "scx", second
        # bpftool cross-check: the same type IDs, member offsets,
        # and map value bound from the reference implementation.
        proc = run_step(
            ["bpftool", "btf", "dump", "file", obj_path,
             "format", "raw"]
        )
        assert proc.returncode == 0, proc.stderr
        dump = proc.stdout
        task = re.search(
            r"\[(\d+)\] STRUCT 'task_struct' size=(\d+) "
            r"vlen=(\d+)", dump
        )
        assert task is not None, dump[:500]
        assert int(task.group(1)) == first["type_id"], dump[:500]
        assert int(task.group(2)) == 312, dump[:500]
        pid = re.search(
            r"'pid' type_id=(\d+) bits_offset=(\d+)", dump
        )
        assert pid is not None, dump[:500]
        assert int(pid.group(2)) == 256, dump[:500]
        assert re.search(
            r"'scx' type_id=(\d+) bits_offset=(\d+)", dump
        ), (
            dump[:500]
        )
        bound = re.search(
            r"nr_elems=4096", dump
        )
        assert bound is not None, dump[:500]
        print("PASS core relocations (reader + bpftool agree)")
    finally:
        shutil.rmtree(workdir)


def test_core_profile_verdicts():
    check_tools("mojo", "llc", "bpftool")
    workdir = tempfile.mkdtemp(prefix="core-verdicts-")
    try:
        obj_path = build_core_object(workdir)
        apache = "Apache-2.0 WITH LLVM-exception"
        report = verify_object(obj_path, CORE_PROFILE, apache, apache)
        assert report.ok, (
            report.structural + report.unsupported + report.license
        )
        base = verify_object(obj_path, BASE_PROFILE, apache, apache)
        assert base.ok is False, "base profile accepted .BTF.ext"
        codes = [item.code for item in base.unsupported]
        assert codes == ["MBPF407"], codes
        print("PASS core profile verdicts (core ok, base MBPF407)")
    finally:
        shutil.rmtree(workdir)


def _ext_file_range(data):
    """Return the file (offset, size) of the ``.BTF.ext`` section."""
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    headers = []
    for index in range(shnum):
        base = shoff + index * shentsize
        headers.append(struct.unpack_from("<IIQQQQIIQQ", data, base))
    strtab = headers[shstrndx]
    for fields in headers:
        end = data.index(b"\0", strtab[4] + fields[0])
        name = data[strtab[4] + fields[0] : end].decode("ascii")
        if name == ".BTF.ext":
            return fields[4], fields[5]
    raise AssertionError("object has no .BTF.ext section")


def _mutate_ext(obj_path, workdir, tag, edit):
    """Copy the genuine object with one ``.BTF.ext`` byte edit."""
    with open(obj_path, "rb") as handle:
        image = bytearray(handle.read())
    offset, size = _ext_file_range(image)
    blob = bytearray(image[offset : offset + size])
    edit(blob)
    assert len(blob) == size, (tag, len(blob), size)
    image[offset : offset + size] = blob
    mutated = os.path.join(workdir, "core_%s.bpf.o" % tag)
    with open(mutated, "wb") as handle:
        handle.write(bytes(image))
    return mutated


def _patch_kind_99(blob):
    (magic, version, _flags, hdr_len) = struct.unpack_from(
        "<HBBI", blob, 0
    )
    assert (magic, version, hdr_len) == (0xEB9F, 1, 32)
    (_foff, _flen, _loff, _llen, coff, _clen) = struct.unpack_from(
        "<IIIIII", blob, 8
    )
    core = hdr_len + coff
    (record_size,) = struct.unpack_from("<I", blob, core)
    assert record_size == 16, record_size
    (_sec, num_info) = struct.unpack_from("<II", blob, core + 4)
    assert num_info == 2, num_info
    kind_at = core + 4 + 8 + 16 + 12
    (kind,) = struct.unpack_from("<I", blob, kind_at)
    assert kind == 2, kind
    struct.pack_into("<I", blob, kind_at, 99)


def _patch_zero_records(blob):
    (magic, version, _flags, hdr_len) = struct.unpack_from(
        "<HBBI", blob, 0
    )
    assert (magic, version, hdr_len) == (0xEB9F, 1, 32)
    (foff, flen, loff, llen, coff, _clen) = struct.unpack_from(
        "<IIIIII", blob, 8
    )
    core = hdr_len + coff
    (_sec, num_info) = struct.unpack_from("<II", blob, core + 4)
    assert num_info == 2, num_info
    struct.pack_into("<I", blob, core + 8, 0)
    struct.pack_into("<I", blob, 28, 12)
    tail = hdr_len + coff + 12
    for index in range(tail, len(blob)):
        blob[index] = 0
    assert (foff, flen, loff, llen) == (0, 20, 20, 28)


def _patch_corrupt_magic(blob):
    assert blob[0:2] == b"\x9f\xeb", blob[0:4]
    blob[0:2] = b"\x00\x00"


def _patch_insn_off_144(blob):
    (magic, version, _flags, hdr_len) = struct.unpack_from(
        "<HBBI", blob, 0
    )
    assert (magic, version, hdr_len) == (0xEB9F, 1, 32)
    (_foff, _flen, _loff, _llen, coff, _clen) = struct.unpack_from(
        "<IIIIII", blob, 8
    )
    core = hdr_len + coff
    (record_size,) = struct.unpack_from("<I", blob, core)
    assert record_size == 16, record_size
    (_sec, num_info) = struct.unpack_from("<II", blob, core + 4)
    assert num_info == 2, num_info
    off_at = core + 4 + 8
    struct.pack_into("<I", blob, off_at, 144)


def _ext_shdr_offset(data):
    """Return the file offset of the ``.BTF.ext`` section header."""
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    headers = []
    for index in range(shnum):
        base = shoff + index * shentsize
        headers.append(
            (base, struct.unpack_from("<IIQQQQIIQQ", data, base))
        )
    strtab = headers[shstrndx][1]
    for base, fields in headers:
        end = data.index(b"\0", strtab[4] + fields[0])
        name = data[strtab[4] + fields[0] : end].decode("ascii")
        if name == ".BTF.ext":
            return base
    raise AssertionError("object has no .BTF.ext section")


def _extend_ext(obj_path, workdir, tag, new_blob):
    """Copy the object with longer ``.BTF.ext`` section bytes.

    The replacement blob is appended at end of file (padded to
    8) and the section header is repointed at it, so no other
    header or byte moves.
    """
    with open(obj_path, "rb") as handle:
        image = bytearray(handle.read())
    shdr_at = _ext_shdr_offset(image)
    new_off = (len(image) + 7) // 8 * 8
    image += b"\0" * (new_off - len(image))
    image += bytes(new_blob)
    struct.pack_into("<Q", image, shdr_at + 24, new_off)
    struct.pack_into("<Q", image, shdr_at + 32, len(new_blob))
    grown = os.path.join(workdir, "core_%s.bpf.o" % tag)
    with open(grown, "wb") as handle:
        handle.write(bytes(image))
    return grown


def _genuine_core_layout(blob):
    """Pin the genuine core table layout; return its facts.

    Returns (core_off, clen, sec_off, rec0, rec1) where each rec
    is (insn_off, type_id, acc_off, kind). Backend drift fails
    the assertions instead of testing dead bytes.
    """
    (magic, version, _flags, hdr_len) = struct.unpack_from(
        "<HBBI", blob, 0
    )
    assert (magic, version, hdr_len) == (0xEB9F, 1, 32)
    (foff, flen, loff, llen, coff, clen) = struct.unpack_from(
        "<IIIIII", blob, 8
    )
    assert (foff, flen, loff, llen, coff) == (0, 20, 20, 28, 48)
    core = hdr_len + coff
    (record_size,) = struct.unpack_from("<I", blob, core)
    assert record_size == 16, record_size
    (sec_off, num_info) = struct.unpack_from("<II", blob, core + 4)
    assert num_info == 2, num_info
    rec0 = struct.unpack_from("<IIII", blob, core + 12)
    rec1 = struct.unpack_from("<IIII", blob, core + 28)
    assert (rec0[3], rec1[3]) == (0, 2), (rec0, rec1)
    assert len(blob) == core + clen, (len(blob), core, clen)
    return core, clen, sec_off, rec0, rec1


def _build_trailing_blob(blob):
    """Genuine ``.BTF.ext`` bytes plus a second relocation group."""
    _core, clen, sec_off, rec0, _rec1 = _genuine_core_layout(blob)
    group = struct.pack("<II", sec_off, 1) + struct.pack(
        "<IIII", 200, rec0[1], rec0[2], 0
    )
    grown = bytearray(bytes(blob) + group)
    struct.pack_into("<I", grown, 28, clen + len(group))
    return bytes(grown)


def _patch_truncate_record(blob):
    (magic, version, _flags, hdr_len) = struct.unpack_from(
        "<HBBI", blob, 0
    )
    assert (magic, version, hdr_len) == (0xEB9F, 1, 32)
    (_foff, _flen, _loff, _llen, coff, _clen) = struct.unpack_from(
        "<IIIIII", blob, 8
    )
    core = hdr_len + coff
    (_sec, num_info) = struct.unpack_from("<II", blob, core + 4)
    assert num_info == 2, num_info
    struct.pack_into("<I", blob, 28, 36)
    tail = hdr_len + coff + 36
    for index in range(tail, len(blob)):
        blob[index] = 0


def test_core_btfext_negatives_refused():
    # Presence is never acceptance: an unsupported relocation
    # kind, a valid header with zero records, a corrupt magic,
    # and a relocated instruction offset each fail under the
    # CO-RE profile with their own diagnostic. Pre-patch
    # assertions pin the genuine layout so backend drift fails
    # loudly instead of testing dead bytes.
    check_tools("mojo", "llc", "bpftool")
    workdir = tempfile.mkdtemp(prefix="core-negatives-")
    try:
        obj_path = build_core_object(workdir)
        apache = "Apache-2.0 WITH LLVM-exception"
        kind = _mutate_ext(obj_path, workdir, "kind99", _patch_kind_99)
        report = verify_object(kind, CORE_PROFILE, apache, apache)
        assert report.ok is False, "kind-99 relocations accepted"
        assert [item.code for item in report.unsupported] == ["MBPF407"]
        assert "kind 99" in report.unsupported[0].explanation, (
            report.unsupported[0].explanation
        )
        zero = _mutate_ext(
            obj_path, workdir, "zerorec", _patch_zero_records
        )
        report = verify_object(zero, CORE_PROFILE, apache, apache)
        assert report.ok is False, "zero-record .BTF.ext accepted"
        assert [item.code for item in report.unsupported] == ["MBPF407"]
        assert "no CO-RE relocation records" in (
            report.unsupported[0].explanation
        ), report.unsupported[0].explanation
        corrupt = _mutate_ext(
            obj_path, workdir, "badmagic", _patch_corrupt_magic
        )
        report = verify_object(corrupt, CORE_PROFILE, apache, apache)
        assert report.ok is False, "corrupt-magic .BTF.ext accepted"
        assert [item.code for item in report.structural] == ["MBPF402"]
        assert "bad .BTF.ext header" in (
            report.structural[0].explanation
        ), report.structural[0].explanation
        moved = _mutate_ext(
            obj_path, workdir, "insn144", _patch_insn_off_144
        )
        report = verify_object(moved, CORE_PROFILE, apache, apache)
        assert report.ok is False, "moved insn offset accepted"
        assert [item.code for item in report.unsupported] == ["MBPF407"]
        assert "insn offset 144" in report.unsupported[0].explanation, (
            report.unsupported[0].explanation
        )
        print("PASS core .BTF.ext negatives refused (distinct codes)")
    finally:
        shutil.rmtree(workdir)


def test_reader_parses_trailing_group():
    # The reader resolves every relocation group to the end of
    # the blob: a second group carrying one more record reads
    # as three relocations (previously the reader stopped
    # after the first group and the trailing record vanished).
    check_tools("mojo", "llc", "bpftool")
    workdir = tempfile.mkdtemp(prefix="core-trailing-")
    try:
        obj_path = build_core_object(workdir)
        with open(obj_path, "rb") as handle:
            image = handle.read()
        sections = read_sections(image)
        grown = _build_trailing_blob(bytearray(sections[".BTF.ext"]))
        trailing = _extend_ext(obj_path, workdir, "trailing", grown)
        reader = load_reader()
        with open(trailing, "rb") as handle:
            result = reader.read_relocations(handle.read())
        genuine = [
            item["insn_off"]
            for item in reader.read_relocations(image)["relocations"]
        ]
        assert len(genuine) == 2, genuine
        assert [item["insn_off"] for item in result["relocations"]] == (
            genuine + [200]
        ), result["relocations"]
        print("PASS reader parses the trailing group (3 relocations)")
    finally:
        shutil.rmtree(workdir)


def test_trailing_group_refused_by_gate():
    # The gate parses to the end too, then fails closed: three
    # relocation shapes are not the pinned two (MBPF407).
    check_tools("mojo", "llc", "bpftool")
    workdir = tempfile.mkdtemp(prefix="core-trailing-gate-")
    try:
        obj_path = build_core_object(workdir)
        with open(obj_path, "rb") as handle:
            image = handle.read()
        sections = read_sections(image)
        grown = _build_trailing_blob(bytearray(sections[".BTF.ext"]))
        trailing = _extend_ext(obj_path, workdir, "trailing", grown)
        apache = "Apache-2.0 WITH LLVM-exception"
        report = verify_object(trailing, CORE_PROFILE, apache, apache)
        assert report.ok is False, "trailing group accepted"
        assert [item.code for item in report.unsupported] == ["MBPF407"]
        assert "insn offset 200" in report.unsupported[0].explanation, (
            report.unsupported[0].explanation
        )
        print("PASS trailing group refused by the gate (MBPF407)")
    finally:
        shutil.rmtree(workdir)


def test_truncated_record_refused_both_sides():
    # A group cut mid-record fails on both sides: the reader
    # raises ReaderError and the gate reports MBPF402.
    check_tools("mojo", "llc", "bpftool")
    workdir = tempfile.mkdtemp(prefix="core-trunc-")
    try:
        obj_path = build_core_object(workdir)
        truncated = _mutate_ext(
            obj_path, workdir, "trunc", _patch_truncate_record
        )
        reader = load_reader()
        with open(truncated, "rb") as handle:
            image = handle.read()
        try:
            reader.read_relocations(image)
        except reader.ReaderError as exc:
            assert "truncated" in str(exc), exc
        else:
            raise AssertionError("truncated record parsed")
        apache = "Apache-2.0 WITH LLVM-exception"
        report = verify_object(truncated, CORE_PROFILE, apache, apache)
        assert report.ok is False, "truncated record accepted"
        assert [item.code for item in report.structural] == ["MBPF402"]
        assert "truncated .BTF.ext record" in (
            report.structural[0].explanation
        ), report.structural[0].explanation
        print("PASS truncated record refused (reader + MBPF402)")
    finally:
        shutil.rmtree(workdir)


def test_reader_missing_terminator_refused():
    # Unterminated strings raise ReaderError, never a bare
    # ValueError from the byte search.
    reader = load_reader()
    blob = struct.pack(
        "<HBBIIIII", 0xEB9F, 1, 0, 24, 0, 0, 0, 3
    ) + b"abc"
    try:
        reader.Btf(blob).string(0)
    except Exception as exc:
        assert type(exc) is reader.ReaderError, type(exc)
        assert "no terminator" in str(exc), exc
    else:
        raise AssertionError("unterminated .BTF string parsed")
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    struct.pack_into("<H", header, 18, 247)
    struct.pack_into("<Q", header, 40, 64)
    struct.pack_into("<HHH", header, 58, 64, 1, 0)
    shdr = struct.pack(
        "<IIQQQQIIQQ", 0, 3, 0, 0, 128, 4, 0, 0, 1, 0
    )
    image = bytes(header) + shdr + b"name"
    try:
        reader.read_sections(image)
    except Exception as exc:
        assert type(exc) is reader.ReaderError, type(exc)
        assert "no terminator" in str(exc), exc
    else:
        raise AssertionError("unterminated section name parsed")
    print("PASS missing terminators raise ReaderError")


def test_reader_negative_member_refused():
    # A negative member index refuses instead of wrapping to
    # the last member; the genuine 0:1 accessor still resolves.
    check_tools("mojo", "llc", "bpftool")
    workdir = tempfile.mkdtemp(prefix="core-negidx-")
    try:
        obj_path = build_core_object(workdir)
        reader = load_reader()
        with open(obj_path, "rb") as handle:
            image = handle.read()
        sections = reader.read_sections(image)
        btf = reader.Btf(sections[".BTF"])
        result = reader.read_relocations(image)
        type_id = result["relocations"][0]["type_id"]
        try:
            reader._resolve_member(btf, type_id, [0, -1])
        except reader.ReaderError as exc:
            assert "out of range" in str(exc), exc
        else:
            raise AssertionError("member -1 wrapped")
        facts = reader._resolve_member(btf, type_id, [0, 1])
        assert facts["member"] == "pid", facts
        print("PASS negative member index refused (0:1 resolves)")
    finally:
        shutil.rmtree(workdir)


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
    print("core object: structure, relocations, and verdicts hold")
    return 0


if __name__ == "__main__":
    sys.exit(main())
