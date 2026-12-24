# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Build one Mojo program the way a user does, with ``mojobpf build``.

A suite that runs or inspects a program calls ``build`` with a manifest.
``beside`` takes the manifest next to an example, also for a variant of the
example in the same directory. ``manifest`` writes one for a program that
has none.
"""

import atexit
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

import guest_proc
import tool_admission

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
LICENSE = "Apache-2.0 WITH LLVM-exception"
# Entry function and section of each kind of program in the test sources.
KINDS = {
    "xdp": ("xdp_entry", "xdp"),
    "tc": ("tc_entry", "classifier"),
    "socket": ("socket_entry", "socket"),
    "tracepoint": ("trace_entry", "tracepoint/syscalls/sys_enter_getpid"),
}


def _read(path):
    with guest_proc.open_consumed(path, "rb") as handle:
        return handle.read()


def beside(source, name="mojobpf.toml"):
    """Return the manifest in the source's directory, naming this source."""
    text = _read(os.path.join(os.path.dirname(source), name)).decode()
    text, count = re.subn(
        r'(?m)^source = ".*"$',
        'source = "%s"' % os.path.basename(source), text,
    )
    assert count == 1, "%s must name one program" % name
    return text


def manifest(source, *maps, kind="xdp", profile="linux-bpfel-v3"):
    """Write a manifest.

    ``maps`` are pairs of map type and entries; a third element names another
    value type than ``u64``. A CO-RE profile sets ``core``.
    """
    entry, section = KINDS[kind]
    lines = [
        "schema_version = 1",
        "[project]", 'name = "program"',
        "[target]", 'profile = "%s"' % profile,
        "core = %s" % ("true" if profile.endswith("-core") else "false"),
        "[artifact]", 'name = "program"',
        'source_license = "%s"' % LICENSE, 'kernel_license = "%s"' % LICENSE,
        "[[programs]]", 'source = "%s"' % os.path.basename(source),
        'entry = "%s"' % entry, 'program_type = "%s"' % kind,
        'section = "%s"' % section,
    ]
    for index, (map_type, entries, *other) in enumerate(maps):
        key, value = (
            ("none", "none") if map_type == "ringbuf"
            else ("u32", other[0] if other else "u64")
        )
        lines += [
            "[[maps]]", 'name = "mojobpf_map%d"' % index,
            'map_type = "%s"' % map_type, 'key_type = "%s"' % key,
            'value_type = "%s"' % value, "max_entries = %d" % entries,
        ]
    return "\n".join(lines) + "\n"


def _run(source, folder, text, *options):
    """Copy a project into ``folder`` and build it into ``folder``/out.

    Return the files of the project and the process.
    """
    project = os.path.join(folder, "project")
    program = os.path.basename(source)
    files = {"mojobpf.toml": text.encode(), program: _read(source)}
    os.makedirs(project)
    for file, data in files.items():
        with open(os.path.join(project, file), "wb") as handle:
            handle.write(data)
    return files, subprocess.run(
        [sys.executable, "-m", "mojobpf", "build",
         "--manifest", os.path.join(project, "mojobpf.toml"),
         "--out-dir", os.path.join(folder, "out"),
         "--lockfile", tool_admission.toolchain_lock(), *options],
        env=dict(os.environ, PYTHONPATH=os.path.join(REPO_ROOT, "src")),
        cwd=project, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, timeout=600,
    )


def build(source, workdir, name, text, *, keep_ir=False):
    """Build ``source`` with manifest ``text``; return the object's path.

    The object is ``<workdir>/<name>.bpf.o``. With ``keep_ir`` the frontend's
    output and the lowered program stay beside it, as ``<name>.ll`` and
    ``<name>.bpf.ll``.
    """
    # The caller's folder gets files only: suites set file permissions there.
    with tempfile.TemporaryDirectory(prefix="mojobpf-driver-") as folder:
        program = os.path.basename(source)
        files, done = _run(
            source, folder, text, *(["--save-temps"] if keep_ir else [])
        )
        if done.returncode != 0 or done.stderr:
            raise AssertionError(
                "%s does not build (exit %d):\n%s%s"
                % (source, done.returncode, done.stdout, done.stderr)
            )
        document = tomllib.loads(text)
        artifact = os.path.join(folder, "out", document["artifact"]["name"])
        guest_proc.verify_captured_project_inputs(
            _read(artifact + ".evidence.json"),
            manifest=("mojobpf.toml", files["mojobpf.toml"]),
            sources=[(program, files[program])],
        )
        path = os.path.join(workdir, name + ".bpf.o")
        shutil.copyfile(artifact + ".bpf.o", path)
        if keep_ir:
            temps, = re.findall(r"(?m)^temps kept at (.+)$", done.stdout)
            entry = document["programs"][0]["entry"]
            shutil.copyfile(
                os.path.join(temps, entry + ".raw.ll"),
                os.path.join(workdir, name + ".ll"),
            )
            lowered, = [
                os.path.join(folder, file)
                for folder, _, found in os.walk(
                    os.path.join(temps, entry + ".adapter"))
                for file in found if file.endswith(".ll")
            ]
            shutil.copyfile(lowered, os.path.join(workdir, name + ".bpf.ll"))
            shutil.rmtree(temps)
    return path


def _workdir(prefix):
    """A folder that is deleted when the tests end."""
    path = tempfile.mkdtemp(prefix=prefix)
    atexit.register(shutil.rmtree, path, ignore_errors=True)
    return path


@functools.lru_cache(maxsize=None)
def build_parts(source, text):
    """Build once; return the frontend's output, the lowered program, the
    object and its path."""
    workdir = _workdir("mojobpf-parts-")
    path = build(source, workdir, "program", text, keep_ir=True)
    return (
        _read(os.path.join(workdir, "program.ll")).decode(),
        _read(os.path.join(workdir, "program.bpf.ll")).decode(),
        _read(path), path,
    )


def map_facts(path):
    """Return ``{name: (type, key size, value size, entries)}`` of an object.

    bpftool reads the object's BTF, so that this does not rest on the reader
    in ``mojobpf.inspect``. A ring buffer has no key and no value: size 0.
    """
    done = subprocess.run(
        ["bpftool", "-j", "btf", "dump", "file", path, "format", "raw"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        timeout=600,
    )
    assert done.returncode == 0, "bpftool: %s" % done.stderr
    types = {item["id"]: item for item in json.loads(done.stdout)["types"]}

    def fact(member):
        # A number is the length of an array, a type what a pointer names.
        target = types[types[member["type_id"]]["type_id"]]
        if member["name"] in ("key", "value"):
            return target["size"]
        return target["nr_elems"]

    facts = {}
    section, = [t for t in types.values()
                if t["kind"] == "DATASEC" and t["name"] == ".maps"]
    for item in section["vars"]:
        variable = types[item["type_id"]]
        got = {member["name"]: fact(member)
               for member in types[variable["type_id"]]["members"]}
        facts[variable["name"]] = (
            got["type"], got.get("key", 0), got.get("value", 0),
            got["max_entries"],
        )
    return facts


def refusal(source, text):
    """Build a program that must be refused; return what the user reads."""
    workdir = _workdir("mojobpf-refused-")
    _, done = _run(source, workdir, text)
    objects = [
        file for _, _, files in os.walk(workdir) for file in files
        if file.endswith(".o")
    ]
    assert done.returncode != 0 and not objects, "%s builds" % source
    return done.stderr


def build_edited(source, workdir, name, text, changes):
    """Build a program that no Mojo source can give; return its path.

    Each change replaces one line of the lowered program with others, and
    ``llc`` assembles the result as the build does. The edited program is
    what a test hands to the kernel to see it refused.
    """
    build(source, workdir, name, text, keep_ir=True)
    lowered = os.path.join(workdir, name + ".bpf.ll")
    with open(lowered, encoding="utf-8") as handle:
        program = handle.read()
    for old, new in changes:
        assert program.count(old) == 1, (
            "%s: %r stands %d times in the lowered program"
            % (name, old, program.count(old))
        )
        program = program.replace(old, new)
    edited = os.path.join(workdir, name + ".edited.ll")
    with open(edited, "w", encoding="utf-8") as handle:
        handle.write(program)
    path = os.path.join(workdir, name + ".bpf.o")
    done = subprocess.run(
        ["llc", "-mtriple=bpfel", "-mcpu=v3", "-filetype=obj", edited,
         "-o", path],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        timeout=600,
    )
    if done.returncode != 0 or done.stderr:
        raise AssertionError(
            "%s: llc failed (exit %d):\n%s"
            % (name, done.returncode, done.stderr)
        )
    return path
