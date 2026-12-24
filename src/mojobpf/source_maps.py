# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Maps declared in the Mojo source, as the build driver sees them.

A program that uses :mod:`mojobpf.maps`' ``ArrayMap``, ``HashMap`` and
the like needs no ``[[maps]]`` table: each map operation is a call of
a symbol that spells the map's facts, and those symbols are visible
in the frontend's output. This module reads the facts from there and
compares them with the finished object and with the manifest. It does
not use anything the lowering reports, so a lowering mistake cannot
hide itself.

Before the frontend has run, only the source text can tell whether
the wider rules for such programs apply. :func:`sources_declare_maps`
answers that with a word search. It is a hint: a wrong "yes" is
corrected after the frontend, when the 1.0.x rules are applied to
every program without such a map operation.

Standard library only.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .diagnostics import Diagnostic, MojobpfError, SEVERITY_ERROR
from .inspect import (
    object_map_key_sizes,
    object_map_specs,
    object_map_value_sizes,
)
from .safeio import MOJO_LIMIT, read_capped
from .sdk import sdk_dir

STAGE_SOURCE_MAPS = "build.backend"
MAX_SOURCE_MAPS = 64
MAX_NAME_LENGTH = 15
MAX_ENTRIES = 0xFFFFFFFF

# Kernel map type numbers by the kind's name in the source and manifest.
MAP_KINDS = {
    "array": 2,
    "percpu_array": 6,
    "hash": 1,
    "lru_hash": 9,
    "percpu_hash": 5,
}
OBJECT_KINDS = {**MAP_KINDS, "ringbuf": 27}
INTEGER_SIZES = {
    "%s%d" % (sign, 8 * size): size
    for sign in "ui"
    for size in (1, 2, 4, 8)
}

_DECLARATION_WORDS = re.compile(
    r"\b(?:Map|ArrayMap|HashMap|LruHashMap|PercpuArrayMap|PercpuHashMap)\b"
    r"|__mojobpf_map_"
)
_DECLARATION = re.compile(
    r"\b(?:Map|ArrayMap|HashMap|LruHashMap|PercpuArrayMap|PercpuHashMap)"
    r"\s*\["
)
_DOCSTRING = re.compile(r'""".*?"""', re.DOTALL)
# What the 1.0.x map handles and operations leave in the output.
_FIXED_MAP_OPERATION = re.compile(
    r"mojobpf_map\d|__mojobpf_(?:lookup|update|delete_elem|ringbuf_\w+)_v1"
)
# Any map operation, even one with facts the lowering will refuse. The
# adapter service selects the general lowering by the same pattern.
_ANY_OPERATION = re.compile(
    r'^declare [^\n]*@"?__mojobpf_map_\w+_v2\.', re.MULTILINE
)
_OPERATION = re.compile(
    r'^declare [^\n]*@"?__mojobpf_map_\w+_v2\.'
    r"(?P<name>\w+)\.(?P<kind>\w+)\.(?P<key>\d+)\.(?P<value>\d+)"
    r'\.(?P<entries>\d+)"?\(',
    re.MULTILINE,
)


@dataclass(frozen=True)
class SourceMap:
    """The facts of one map declared in the source."""

    kind: str
    key_size: int
    value_size: int
    max_entries: int


def _source_texts(
    manifest_path: str, sources: Iterable[str]
) -> Iterator[tuple[str, str]]:
    """The path and text of each source, then of each imported module."""
    # The inputs module itself imports the manifest module.
    from .inputs import InputError, discover_imports, resolve_under_root

    project = os.path.dirname(os.path.abspath(manifest_path))
    try:
        paths = [
            path
            for path in (os.path.join(project, name) for name in sources)
            if resolve_under_root(path, os.path.realpath(project))
        ]
    except ValueError:  # a NUL byte, refused by the manifest parser
        return

    def texts(names: Iterable[str]) -> Iterator[tuple[str, str]]:
        for name in names:
            try:
                data = read_capped(name, limit=MOJO_LIMIT, kind="Mojo source")
            except (OSError, ValueError):
                continue
            yield name, data.decode("utf-8", "replace")

    yield from texts(paths)
    try:
        imports = discover_imports(
            tuple(paths), project_dir=project, sdk_dir=sdk_dir()
        )
    except (InputError, OSError, ValueError):
        return
    yield from texts(imports)


def sources_declare_maps(
    manifest_path: str, sources: Iterable[str]
) -> bool:
    """Whether a source or a module it imports names a map type."""
    return any(
        _DECLARATION_WORDS.search(text)
        for _, text in _source_texts(manifest_path, sources)
    )


def unused_declaration(
    manifest_path: str, source: str, ir_text: str
) -> Diagnostic | None:
    """Explain why a program with a map declaration got the 1.0.x rules.

    ``ir_text`` is the frontend's output, which has no operation on a
    source-declared map. The answer is ``None`` when the program uses
    the 1.0.x maps, or when no source line declares a map.
    """
    if _FIXED_MAP_OPERATION.search(ir_text):
        return None
    for path, text in _source_texts(manifest_path, [source]):
        # Blank out docstrings, keeping the line numbers.
        code = _DOCSTRING.sub(lambda m: "\n" * m[0].count("\n"), text)
        for number, line in enumerate(code.splitlines(), 1):
            if _DECLARATION.search(line.partition("#")[0]):
                return Diagnostic(
                    code="MBPF338",
                    stage="build.frontend",
                    severity=SEVERITY_ERROR,
                    explanation="the program declares maps but never uses "
                    "one, so the rules for programs without them apply",
                    location="%s:%d: %s" % (path, number, line),
                    remedy="call lookup, update or delete on a declared "
                    "map, or remove the declarations",
                )
    return None


def manifest_map_problem(entry) -> str | None:
    """Why a ``[[maps]]`` entry cannot describe a source-declared map."""
    if entry.map_type not in MAP_KINDS:
        return "map_type %r is not one of: %s" % (
            entry.map_type, ", ".join(MAP_KINDS),
        )
    for field in ("key_type", "value_type"):
        if getattr(entry, field) not in INTEGER_SIZES:
            return "%s %r is not one of: %s" % (
                field, getattr(entry, field), ", ".join(INTEGER_SIZES),
            )
    if not 1 <= entry.max_entries <= MAX_ENTRIES:
        return "max_entries %d is not a number from 1 to %d" % (
            entry.max_entries, MAX_ENTRIES,
        )
    if len(entry.name) > MAX_NAME_LENGTH:
        return "map name %r is longer than %d characters" % (
            entry.name, MAX_NAME_LENGTH,
        )
    return None


def has_source_maps(ir_text: str) -> bool:
    """Whether the frontend's output contains a map operation."""
    return _ANY_OPERATION.search(ir_text) is not None


def declared_maps(ir_text: str) -> dict[str, SourceMap]:
    """The maps of every map operation in the frontend's output.

    The lowering has already refused malformed symbols and
    conflicting facts when the driver calls this.
    """
    return {
        match["name"]: SourceMap(
            kind=match["kind"],
            key_size=int(match["key"]),
            value_size=int(match["value"]),
            max_entries=int(match["entries"]),
        )
        for match in _OPERATION.finditer(ir_text)
    }


def _mismatch(explanation: str, location: str, remedy: str) -> Diagnostic:
    return Diagnostic(
        code="MBPF216",
        stage=STAGE_SOURCE_MAPS,
        severity=SEVERITY_ERROR,
        explanation=explanation,
        location=location,
        remedy=remedy,
    )


def manifest_maps(manifest, names: Iterable[str]) -> dict[str, SourceMap]:
    """The ``[[maps]]`` entries with these names, as facts.

    They describe the maps of a program that uses ``MapHandle``,
    ``RingbufHandle`` and the like. A ring buffer has no key or value.
    """
    names = set(names)
    sizes = {**INTEGER_SIZES, "none": 0, "bytes4096": 4096}
    return {
        entry.name: SourceMap(
            kind=entry.map_type,
            key_size=sizes.get(entry.key_type, -1),
            value_size=sizes.get(entry.value_type, -1),
            max_entries=entry.max_entries,
        )
        for entry in manifest.maps
        if entry.name in names
    }


def object_problem(
    staged_obj: str, declared: dict[str, SourceMap],
    where: str = "source",
) -> Diagnostic | None:
    """Compare the object's map BTF with the declared facts."""
    try:
        keys = object_map_key_sizes(staged_obj)
        values = object_map_value_sizes(staged_obj)
        built = {
            name: (kind, keys.get(name), values.get(name), entries)
            for name, kind, entries in object_map_specs(staged_obj)
        }
    except MojobpfError as exc:
        return exc.diagnostic
    wanted = {
        name: (
            OBJECT_KINDS.get(item.kind), item.key_size, item.value_size,
            item.max_entries,
        )
        for name, item in declared.items()
    }
    if built == wanted:
        return None
    return _mismatch(
        "the built object describes the maps (type, key size, value "
        "size, entries) %r but the %s declares %r" % (built, where, wanted),
        staged_obj,
        "report this as a compiler defect",
    )


def manifest_problem(
    manifest, declared: dict[str, SourceMap]
) -> Diagnostic | None:
    """Compare ``[[maps]]`` entries with the source, field by field.

    Maps the source declares need no entry; an entry that exists
    must state the same facts.
    """
    for index, entry in enumerate(manifest.maps):
        item = declared.get(entry.name)
        if item is None:
            continue
        for field, listed, actual in (
            ("map_type", entry.map_type, item.kind),
            ("key_type size", INTEGER_SIZES.get(entry.key_type),
             item.key_size),
            ("value_type size", INTEGER_SIZES.get(entry.value_type),
             item.value_size),
            ("max_entries", entry.max_entries, item.max_entries),
        ):
            if listed != actual:
                return _mismatch(
                    "the manifest gives map %r the %s %s, but the "
                    "source declares %s"
                    % (entry.name, field, listed, actual),
                    "%s: maps[%d]" % (manifest.manifest_path, index),
                    "correct the [[maps]] entry, or remove it: maps "
                    "declared in the source need none",
                )
    return None


def unused_map_problem(manifest, used: set[str]) -> Diagnostic | None:
    """Refuse a ``[[maps]]`` entry for a map no program uses."""
    for index, entry in enumerate(manifest.maps):
        if entry.name not in used:
            return _mismatch(
                "the manifest lists map %r, which the source never uses"
                % (entry.name,),
                "%s: maps[%d]" % (manifest.manifest_path, index),
                "remove the [[maps]] entry or use the map",
            )
    return None
