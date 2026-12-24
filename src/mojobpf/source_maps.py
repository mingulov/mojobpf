# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Maps declared in the Mojo source, as the build driver sees them.

A program that uses :mod:`mojobpf.maps`' ``ArrayMap``, ``HashMap`` and
the like needs no ``[[maps]]`` table: each map operation is a call of
a symbol that spells the map's facts, and those symbols are visible
in the frontend's output. This module reads the facts from there and
compares them with the finished object and with the manifest. It does
not use anything the lowering reports, so a lowering mistake cannot
hide itself.

Standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from .diagnostics import Diagnostic, MojobpfError, SEVERITY_ERROR
from .inspect import (
    object_map_key_sizes,
    object_map_specs,
    object_map_value_sizes,
)

STAGE_SOURCE_MAPS = "build.backend"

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

# Of every type in a [[maps]] entry. bytes4096 is a map value that a program
# with CO-RE relocations reads.
_SIZES = {**INTEGER_SIZES, "none": 0, "bytes4096": 4096}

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


def manifest_map_problem(entry) -> str | None:
    """Why a ``[[maps]]`` entry describes no map this version can build."""
    if entry.map_type == "ringbuf":  # a ring buffer has no key or value
        types = (("key_type", ("none",)), ("value_type", ("none",)))
    else:
        types = (
            ("key_type", tuple(INTEGER_SIZES)),
            ("value_type", (*INTEGER_SIZES, "bytes4096")),
        )
    for field, allowed in (("map_type", tuple(OBJECT_KINDS)), *types):
        if getattr(entry, field) not in allowed:
            return "%s %r of map %r is not one of: %s" % (
                field, getattr(entry, field), entry.name, ", ".join(allowed),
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
    return {
        entry.name: SourceMap(
            kind=entry.map_type,
            key_size=_SIZES.get(entry.key_type, -1),
            value_size=_SIZES.get(entry.value_type, -1),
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
    left_out = sorted(set(wanted) - set(built))
    if where == "source" and built == {
        name: facts for name, facts in wanted.items() if name in built
    }:
        return _mismatch(
            "only a function that nothing calls uses the map %s, so the "
            "object does not have it" % ", ".join(map(repr, left_out)),
            staged_obj,
            "call the function or remove it",
        )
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
            ("value_type size", _SIZES.get(entry.value_type),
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
