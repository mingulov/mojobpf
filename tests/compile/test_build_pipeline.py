# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Pipeline tests: the build interface end to end, with the real tools.

Builds programs through ``build_project`` and the ``mojobpf build`` CLI.
The frontend's IR and the objects of the canonical programs must match
their pinned hashes. Other tests change a program or its manifest and
check what the object does, or how the build refuses it.

Requires the working Mojo compiler and LLVM ``llc`` on PATH (for
example the project pixi environment plus system LLVM). A missing tool
is reported as an environment failure; a hash mismatch or a build
failure is a proof failure. Neither ever passes.

Runnable directly (``python3 tests/compile/test_build_pipeline.py``)
or under any ``test_``-style runner. Standard library only.
"""

import dataclasses
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import pytest

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"
    ),
)
sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..",
        "src", "mojobpf", "resources", "adapter",
    ),
)

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "harness"
    ),
)

import audit  # noqa: E402
from bpf_interp import PID_TGID, Machine  # noqa: E402
import mojobpf.build as build_module  # noqa: E402
from mojobpf.build import (  # noqa: E402
    BuildRequest,
    LOWERED_CALLEE_MARKERS,
    QUALIFIED_COMBINED_ADD_IMMS,
    QUALIFIED_CORE_ADD_IMMS,
    QUALIFIED_EVENT_ADD_IMMS,
    QUALIFIED_MAP_ADD_IMMS,
    QUALIFIED_RESERVE_ADD_IMMS,
    QUALIFIED_SHAPE_IMMS,
    QUALIFIED_SKB_ADD_IMMS,
    QUALIFIED_SKB_LOADMAP_ADD_IMMS,
    QUALIFIED_TRACEPOINT_ADD_IMMS,
    QUALIFIED_UPROBE_ADD_IMMS,
    PARSED_MAP_TYPE_KINDS,
    _discover_imports,
    _parsed_object_kind,
    _resolves_to_sdk,
    _sdk_dir,
    _verify_gate_outcome,
    build_project,
)
from mojobpf.evidence import (  # noqa: E402
    CacheInputs,
    HashedFile,
    cache_key,
)
from mojobpf.inspect import (  # noqa: E402
    object_map_key_sizes,
    object_map_specs,
    object_map_value_sizes,
)
from mojobpf.manifest import parse_manifest  # noqa: E402
from mojobpf.source_maps import manifest_maps, object_problem  # noqa: E402

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
CLASSIFIER_SOURCE = os.path.join(
    REPO_ROOT, "examples", "xdp_pass", "xdp_pass.mojo"
)
MAP_SOURCE = os.path.join(REPO_ROOT, "tests", "compile",
                          "map_roundtrip.mojo")
UNCHECKED_SOURCE = os.path.join(REPO_ROOT, "tests", "compile",
                                "map_unchecked.mojo")
SDK_CLASSIFIER_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "subset", "subset_loop_sum.mojo"
)
MUTATED_SOURCE = os.path.join(REPO_ROOT, "tests", "compile",
                             "map_roundtrip_mutated.mojo")
COMBINED_SOURCE = os.path.join(
    REPO_ROOT, "examples", "packet_counter", "packet_counter.mojo"
)
COMBINED_MUTATED_SOURCE = os.path.join(
    REPO_ROOT, "examples", "packet_counter",
    "packet_counter_bytesum_mutated.mojo",
)
BAD_SOURCE = os.path.join(REPO_ROOT, "tests", "compile", "probe_bad.mojo")
SUBPROG_SOURCE = os.path.join(
    REPO_ROOT, "examples", "subprog_call", "decision.mojo"
)
SUBPROG_ENTRY_FIRST_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "subprog_entry_first.mojo"
)
SUBPROG_RECURSION_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "subprog_recursion_attempt.mojo"
)
UPROBE_SOURCE = os.path.join(
    REPO_ROOT, "examples", "uprobe_counter", "counter.mojo"
)
UPROBE_MUTANT_SOURCE = os.path.join(
    REPO_ROOT,
    "examples",
    "uprobe_counter",
    "counter_inverted_mutated.mojo",
)
UPROBE_MANIFEST = os.path.join(
    REPO_ROOT, "examples", "uprobe_counter", "mojobpf.toml"
)
SOCKET_SOURCE = os.path.join(
    REPO_ROOT, "examples", "socket_classifier", "socket.mojo"
)
SOCKET_MANIFEST = os.path.join(
    REPO_ROOT, "examples", "socket_classifier", "mojobpf.toml"
)
TC_STORE_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "tc_store.mojo"
)
TC_LOADMAP_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "tc_loadmap.mojo"
)
SERVICE = os.path.join(
    REPO_ROOT, "src", "mojobpf", "resources", "adapter", "adapter_service.py"
)
SRC_DIR = os.path.join(REPO_ROOT, "src")
LOCKFILE = os.path.join(REPO_ROOT, "toolchains.lock.json")

# SHA-256 of what the frontend and the whole build must reproduce.
EXPECTED_PINS = {
    "classifier": {
        "raw_ir":
            "aea81a0f56b2ecbaecd3b84c04cc3c3c373c7759ccacdcb30380ab2d2b32a39a",
        "object":
            "17570ee79a16b64ccc4f723d00d26ae316a286cffdd3382ba3a6e6b4be95097c",
    },
    "map": {
        "raw_ir":
            "699d4a9797fc4f318064adb7f93e33df5c11e52c316d20c59c005b436241ab49",
        "object":
            "741a97051533b2ab303593c3ea1422c72a5a89addc5228d2b71b8b6a5fda3652",
    },
    "tracepoint": {
        "raw_ir":
            "0a7cbc6a1bae8aaf2c14792e1659700b3102040d1ed81c6f941c1adeeddfe9c7",
        "object":
            "9742927fffe8e5445b6f4c6429b34233c63632bbc0bd8aae6e015212827c9aae",
    },
    "event": {
        "raw_ir":
            "1839440caeb6fd6b680aeeffc3e83b8c5843928bd370949c36522e080df2c69b",
        "object":
            "61ff0825a6e284e7bb88d35e1cef80adb5be580bf8bc15a8db6fb65ce94c7cbf",
    },
    "event_small": {
        "raw_ir":
            "3ceb19693fb0674655a443867396118d464752e66e94176a00047a34234f4f3c",
        "object":
            "8f61138c79080273908ee0edfcb1d259183b9b66fe1097cd7f70f20d935055d7",
    },
    "uprobe": {
        "raw_ir":
            "e95d4c1279e63227db1ce4eca7e10735d5a5b8b3fb2eb4f1cf9445617fc21ba2",
        "object":
            "5f47bb59fd7edda93d34b201283a1b13d8712d0e749ea8cfda5a689306642daa",
    },
    "reserve": {
        "object":
            "7dbf51ad59555ec7016cb121dbfdd4b5a15f352b0f17b3271f0d6022b68b1a50",
    },
    "core": {
        "raw_ir":
            "d5f41fb976c047a2cef42656b5cbc02d7f64343978954d7e034f7c29a014b113",
        "adapted_ir":
            "ba336ce6a342c87e7fa6186b3c2c8730b9b3b0f494845d257644590c22de63cd",
        "object":
            "c0adc9355b3decb8e9c81bac239db82219fe57634948515d30827b83e9253fe0",
    },
    "subprog": {
        "object":
            "6bc42a7e1cbd90befb7f01a2a4a2a4d0442561792f46248cce9afb3e404b8b56",
    },
    "hash": {
        "object":
            "6658573be7627fd96acde1ce9ddd518b5f79d7e84f3ce24da8914682c74ec22a",
    },
    "skb_socket": {
        "raw_ir":
            "daac962acc76c45f62dad247458511f66b41258b556f18352917648041e3a7f3",
        "object":
            "91280a3185383fe983e22dbe113b40cb31e5b55436f7a67209539b7f1be9ee1c",
    },
    "skb_store": {
        "raw_ir":
            "bd21502f8072979fd19bd365d08bb0b30fd0c5e7b1261158735d174955460f55",
        "object":
            "dcaf80fb7fc78252b64f37bcac28949778f125b27e67aa8cae3d895e62d84db7",
    },
    "skb_loadmap": {
        "raw_ir":
            "e9fe21a52a10c000936592f775cc9363bb53b6f01e690459636b3633035ba951",
        "object":
            "381738ea60ca6149634c56081824dd9cbfbd1bfc1acc6a02e57c9122a9d82bc3",
    },
}

MANIFEST_TEMPLATE = """\
schema_version = 1

[project]
name = "{project}"

[target]
profile = "linux-bpfel-v3"
core = false

[artifact]
name = "{artifact}"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "{source}"
entry = "{entry}"
program_type = "xdp"
section = "xdp"
{maps}
"""

HASH_MANIFEST_TEMPLATE = """\
schema_version = 1

[project]
name = "{project}"

[target]
profile = "linux-bpfel-v3-hash"
core = false

[artifact]
name = "{artifact}"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "{source}"
entry = "{entry}"
program_type = "xdp"
section = "xdp"
{maps}
"""

LRU_MANIFEST_TEMPLATE = """\
schema_version = 1

[project]
name = "{project}"

[target]
profile = "linux-bpfel-v3-lru"
core = false

[artifact]
name = "{artifact}"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "{source}"
entry = "{entry}"
program_type = "xdp"
section = "xdp"
{maps}
"""
# The per-CPU-hash profile id is refused (MBPF101): manifests
# built from this template exercise the refusal gate, never a
# build. The retained Lane-A lowering bypasses manifests.
PERCPUHASH_MANIFEST_TEMPLATE = """\
schema_version = 1

[project]
name = "{project}"

[target]
profile = "linux-bpfel-v3-percpu-hash"
core = false

[artifact]
name = "{artifact}"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "{source}"
entry = "{entry}"
program_type = "xdp"
section = "xdp"
{maps}
"""

SUBPROG_MANIFEST_TEMPLATE = """\
schema_version = 1

[project]
name = "{project}"

[target]
profile = "linux-bpfel-v3-subprog"
core = false

[artifact]
name = "{artifact}"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "{source}"
entry = "{entry}"
program_type = "xdp"
section = "xdp"
{maps}
"""

MAPS_BLOCK = """\
[[maps]]
name = "mojobpf_map0"
map_type = "array"
key_type = "u32"
value_type = "u64"
max_entries = 1
"""

MAPS_BLOCK_TWO = """\
[[maps]]
name = "mojobpf_map0"
map_type = "array"
key_type = "u32"
value_type = "u64"
max_entries = 2
"""

MAPS_BLOCK_TEMPLATE = """\
[[maps]]
name = "mojobpf_map0"
map_type = "{map_type}"
key_type = "u32"
value_type = "u64"
max_entries = {max_entries}
"""

TRACEPOINT_MANIFEST_TEMPLATE = """\
schema_version = 1

[project]
name = "{project}"

[target]
profile = "linux-bpfel-v3"
core = false

[artifact]
name = "{artifact}"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "{source}"
entry = "trace_entry"
program_type = "tracepoint"
section = "tracepoint/syscalls/sys_enter_getpid"
{maps}
"""

UPROBE_MANIFEST_TEMPLATE = """\
schema_version = 1

[project]
name = "{project}"

[target]
profile = "linux-bpfel-v3-uprobe"
core = false

[artifact]
name = "{artifact}"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "{source}"
entry = "uprobe_entry"
program_type = "uprobe"
section = "uprobe"
{maps}
"""

CORE_MANIFEST_TEMPLATE = """\
schema_version = 1

[project]
name = "{project}"

[target]
profile = "linux-bpfel-v3-core"
core = true

[artifact]
name = "{artifact}"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "{source}"
entry = "xdp_entry"
program_type = "xdp"
section = "xdp"
{maps}
"""

CORE_MAPS_BLOCK = """\
[[maps]]
name = "mojobpf_map0"
map_type = "array"
key_type = "u32"
value_type = "bytes4096"
max_entries = 1
"""

RMW_SOURCES = {
    2: os.path.join(REPO_ROOT, "tests", "compile", "maps_rmw2.mojo"),
    3: os.path.join(REPO_ROOT, "tests", "compile", "maps_rmw3.mojo"),
    4: os.path.join(REPO_ROOT, "tests", "compile", "maps_rmw4.mojo"),
}
DELETE_SOURCES = {
    count: os.path.join(
        REPO_ROOT, "tests", "compile", "maps_delete%d.mojo" % count
    )
    for count in (1, 2, 3, 4)
}
PERCPU_RMW_SOURCES = {
    count: os.path.join(
        REPO_ROOT, "tests", "compile", "percpu_rmw%d.mojo" % count
    )
    for count in (1, 2, 3, 4)
}
PERCPU_DELETE_SOURCES = {
    count: os.path.join(
        REPO_ROOT, "tests", "compile", "percpu_delete%d.mojo" % count
    )
    for count in (1, 2, 3, 4)
}
PERCPU_COMBINED_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "percpu_combined.mojo"
)
HASH_RMW_SOURCES = {
    count: os.path.join(
        REPO_ROOT, "tests", "compile", "hash_rmw%d.mojo" % count
    )
    for count in (1, 2, 3, 4)
}
HASH_DELETE_SOURCES = {
    count: os.path.join(
        REPO_ROOT, "tests", "compile", "hash_delete%d.mojo" % count
    )
    for count in (1, 2, 3, 4)
}
LRU_RMW_SOURCES = {
    count: os.path.join(
        REPO_ROOT, "tests", "compile", "lru_rmw%d.mojo" % count
    )
    for count in (1, 2, 3, 4)
}
LRU_DELETE_SOURCES = {
    count: os.path.join(
        REPO_ROOT, "tests", "compile", "lru_delete%d.mojo" % count
    )
    for count in (1, 2, 3, 4)
}
PERCPUHASH_RMW_SOURCES = {
    count: os.path.join(
        REPO_ROOT, "tests", "compile", "percpuhash_rmw%d.mojo" % count
    )
    for count in (1, 2, 3, 4)
}
PERCPUHASH_DELETE_SOURCES = {
    count: os.path.join(
        REPO_ROOT, "tests", "compile", "percpuhash_delete%d.mojo" % count
    )
    for count in (1, 2, 3, 4)
}
PERCPUHASH_MIXED_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "maps_percpuhash_mixed.mojo"
)
GETNEXT_ATTEMPT_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "maps_getnext_attempt.mojo"
)
TRACEPOINT_SOURCE = os.path.join(
    REPO_ROOT, "examples", "tracepoint_counter", "counter.mojo"
)
TRACEPOINT_MANIFEST = os.path.join(
    REPO_ROOT, "examples", "tracepoint_counter", "mojobpf.toml"
)
RESERVE_MANIFEST = os.path.join(
    REPO_ROOT, "examples", "ringbuf_reserve", "mojobpf.toml"
)
SUBPROG_MANIFEST = os.path.join(
    REPO_ROOT, "examples", "subprog_call", "mojobpf.toml"
)
HASH_MANIFEST = os.path.join(
    REPO_ROOT, "examples", "hash_counter", "mojobpf.toml"
)
EVENT_SOURCE = os.path.join(
    REPO_ROOT, "examples", "tracepoint_events", "emitter.mojo"
)
EVENT_SMALL_SOURCE = os.path.join(
    REPO_ROOT, "examples", "tracepoint_events", "emitter_small.mojo"
)
EVENT_MANIFEST = os.path.join(
    REPO_ROOT, "examples", "tracepoint_events", "mojobpf.toml"
)
TRACEPOINT_COUNT_TWO_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "tracepoint_count_two_attempt.mojo"
)
TRACEPOINT_CTX_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "tracepoint_ctx_attempt.mojo"
)
CORE_SOURCE = os.path.join(
    REPO_ROOT, "tests", "core", "core_read.mojo"
)


class EnvironmentFailure(Exception):
    """The toolchain needed by this test is missing or broken."""


def check_tools():
    for tool in ("mojo", "llc"):
        if shutil.which(tool) is None:
            raise EnvironmentFailure("%s not found on PATH" % tool)
    for path in (
        CLASSIFIER_SOURCE, MAP_SOURCE, SDK_CLASSIFIER_SOURCE,
        COMBINED_SOURCE, COMBINED_MUTATED_SOURCE, BAD_SOURCE,
        TRACEPOINT_SOURCE, TRACEPOINT_MANIFEST,
        TRACEPOINT_COUNT_TWO_SOURCE, TRACEPOINT_CTX_SOURCE,
        CORE_SOURCE, SUBPROG_SOURCE, SUBPROG_ENTRY_FIRST_SOURCE,
        SUBPROG_RECURSION_SOURCE, SERVICE, LOCKFILE,
    ):
        if not os.path.isfile(path):
            raise EnvironmentFailure("missing repo file: %s" % path)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_project(source, entry, artifact, with_maps, dirname="proj",
                  max_entries=1, map_type="array", template=None):
    """Copy a canonical source into a fresh project; return paths."""
    parent = tempfile.mkdtemp(prefix="build-pipeline-")
    root = os.path.join(parent, dirname)
    os.makedirs(root)
    filename = os.path.basename(source)
    staged = os.path.join(root, filename)
    shutil.copyfile(source, staged)
    if with_maps:
        if max_entries == 2 and map_type == "array":
            maps = MAPS_BLOCK_TWO
        elif max_entries == 1 and map_type == "array":
            maps = MAPS_BLOCK
        else:
            maps = MAPS_BLOCK_TEMPLATE.format(
                map_type=map_type, max_entries=max_entries
            )
    else:
        maps = ""
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(
            (template or MANIFEST_TEMPLATE).format(
                project="%s-proj" % entry,
                artifact=artifact,
                source=filename,
                entry=entry,
                maps=maps,
            )
        )
    return manifest_path, os.path.join(root, "out")


def build(manifest_path, out_dir, save_temps=False):
    return build_project(
        BuildRequest(
            manifest_path=manifest_path,
            out_dir=out_dir,
            adapter_path=SERVICE,
            save_temps=save_temps,
            lockfile_path=LOCKFILE,
        )
    )


def write_tracepoint_project(source, artifact, max_entries=2,
                             entry="trace_entry"):
    """Stage a tracepoint source with its manifest; return paths."""
    parent = tempfile.mkdtemp(prefix="build-tracepoint-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    filename = os.path.basename(source)
    staged = os.path.join(root, filename)
    shutil.copyfile(source, staged)
    if max_entries == 2:
        maps = MAPS_BLOCK_TWO
    else:
        maps = MAPS_BLOCK_TEMPLATE.format(
            map_type="array", max_entries=max_entries
        )
    manifest_text = TRACEPOINT_MANIFEST_TEMPLATE.format(
        project="tracepoint-proj",
        artifact=artifact,
        source=filename,
        maps=maps,
    )
    if entry != "trace_entry":
        manifest_text = manifest_text.replace(
            'entry = "trace_entry"', 'entry = "%s"' % entry
        )
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(manifest_text)
    return manifest_path, os.path.join(root, "out")


def write_uprobe_project(source, artifact, max_entries=2,
                         pair=("uprobe", "uprobe")):
    """Stage a uprobe source with its manifest; return paths."""
    parent = tempfile.mkdtemp(prefix="build-uprobe-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    filename = os.path.basename(source)
    staged = os.path.join(root, filename)
    shutil.copyfile(source, staged)
    if max_entries == 2:
        maps = MAPS_BLOCK_TWO
    else:
        maps = MAPS_BLOCK_TEMPLATE.format(
            map_type="array", max_entries=max_entries
        )
    manifest_text = UPROBE_MANIFEST_TEMPLATE.format(
        project="uprobe-proj",
        artifact=artifact,
        source=filename,
        maps=maps,
    )
    if pair != ("uprobe", "uprobe"):
        manifest_text = manifest_text.replace(
            'program_type = "uprobe"',
            'program_type = "%s"' % pair[0],
        ).replace(
            'section = "uprobe"', 'section = "%s"' % pair[1]
        )
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(manifest_text)
    return manifest_path, os.path.join(root, "out")


EVENT_MAPS_BLOCK_TEMPLATE = """\
[[maps]]
name = "mojobpf_map0"
map_type = "array"
key_type = "u32"
value_type = "u64"
max_entries = {max_entries}

[[maps]]
name = "mojobpf_map1"
map_type = "ringbuf"
key_type = "none"
value_type = "none"
max_entries = {ring_size}
"""


def write_event_project(source, artifact, max_entries=4,
                        ring_size=131072):
    """Stage an event source with its two-map manifest; return paths."""
    parent = tempfile.mkdtemp(prefix="build-event-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    filename = os.path.basename(source)
    staged = os.path.join(root, filename)
    shutil.copyfile(source, staged)
    maps = EVENT_MAPS_BLOCK_TEMPLATE.format(
        max_entries=max_entries, ring_size=ring_size
    )
    manifest_text = TRACEPOINT_MANIFEST_TEMPLATE.format(
        project="event-proj",
        artifact=artifact,
        source=filename,
        maps=maps,
    )
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(manifest_text)
    return manifest_path, os.path.join(root, "out")


def assert_failure(result, out_dir):
    assert result.success is False, "failing build reported success"
    assert result.artifacts == (), "failing build reported artifacts"
    assert result.diagnostics, "failing build carried no diagnostics"
    assert not os.path.exists(out_dir) or (
        [name for name in os.listdir(out_dir) if name.endswith(".bpf.o")]
        == []
    ), "failing build left an object behind"


SKB_MANIFEST_TEMPLATE = """\
schema_version = 1

[project]
name = "{project}"

[target]
profile = "linux-bpfel-v3-net"
core = false

[artifact]
name = "{artifact}"
source_license = "Apache-2.0 WITH LLVM-exception"
kernel_license = "Apache-2.0 WITH LLVM-exception"

[[programs]]
source = "{source}"
entry = "{entry}"
program_type = "{program_type}"
section = "{section}"
{maps}
"""

SKB_MAPS_BLOCK_TWO = """\
[[maps]]
name = "mojobpf_map0"
map_type = "array"
key_type = "u32"
value_type = "u64"
max_entries = 2
"""


def write_skb_project(source, entry, program_type, section, artifact,
                      maps=""):
    """Stage a net source with its manifest; return paths."""
    parent = tempfile.mkdtemp(prefix="build-skb-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    filename = os.path.basename(source)
    shutil.copyfile(source, os.path.join(root, filename))
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(
            SKB_MANIFEST_TEMPLATE.format(
                project="%s-proj" % entry,
                artifact=artifact,
                source=filename,
                entry=entry,
                program_type=program_type,
                section=section,
                maps=maps,
            )
        )
    return manifest_path, os.path.join(root, "out")


def write_core_project(artifact):
    """Stage the relocation probe with its manifest; return paths."""
    parent = tempfile.mkdtemp(prefix="build-core-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    filename = os.path.basename(CORE_SOURCE)
    shutil.copyfile(CORE_SOURCE, os.path.join(root, filename))
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(
            CORE_MANIFEST_TEMPLATE.format(
                project="core-probe",
                artifact=artifact,
                source=filename,
                maps=CORE_MAPS_BLOCK,
            )
        )
    return manifest_path, os.path.join(root, "out")


def _section_file_range(data, want):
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
        if name == want:
            return fields[4], fields[5]
    raise AssertionError("object has no %s section" % want)


def _member_bound_offset(data, var_name, legacy_name, modern_name):
    """Return the file offset of a map member bound with its old value.

    Walks DATASEC ``.maps`` -> the named VAR -> STRUCT member
    ``legacy_name`` -> pointer target ARRAY (legacy spelling) or
    member ``modern_name`` -> pointer target INT size (modern
    typed spelling), asserting every hop, so BTF drift fails
    loudly instead of patching dead bytes.
    """
    boff, blen = _section_file_range(data, ".BTF")
    blob = data[boff : boff + blen]
    (magic, version, _flags, hdr_len) = struct.unpack_from(
        "<HBBI", blob, 0
    )
    assert (magic, version, hdr_len) == (0xEB9F, 1, 24)
    (type_off, type_len, str_off, _str_len) = struct.unpack_from(
        "<IIII", blob, 8
    )
    assert (type_off, str_off) == (0, type_len)
    strings = blob[24 + type_len :]

    def _string(off):
        assert 0 <= off < len(strings), off
        end = strings.index(b"\0", off)
        return strings[off:end].decode("ascii")

    records = []
    pos, end = 24, 24 + type_len
    while pos < end:
        start = pos
        (name_off, info, size_or_type) = struct.unpack_from(
            "<III", blob, pos
        )
        kind = (info >> 24) & 0xF
        vlen = info & 0xFFFF
        pos += 12
        name = _string(name_off)
        if kind == 1:
            pos += 4
            payload = size_or_type
        elif kind in (2, 12):
            payload = size_or_type
        elif kind == 13:
            pos += 8 * vlen
            payload = size_or_type
        elif kind == 3:
            (_elem, _index, nelems) = struct.unpack_from(
                "<III", blob, pos
            )
            pos += 12
            payload = nelems
        elif kind in (4, 5):
            members = []
            for _ in range(vlen):
                (m_name, m_type, m_off) = struct.unpack_from(
                    "<III", blob, pos
                )
                pos += 12
                members.append((_string(m_name), m_type, m_off))
            payload = members
        elif kind == 14:
            pos += 4
            payload = size_or_type
        elif kind == 15:
            entries = []
            for _ in range(vlen):
                entries.append(struct.unpack_from("<III", blob, pos))
                pos += 12
            payload = entries
        else:
            raise AssertionError("unexpected BTF kind %d" % kind)
        records.append((name, kind, payload, boff + start))
    assert pos == end, (pos, end)

    def _record(type_id):
        assert 1 <= type_id <= len(records), type_id
        return records[type_id - 1]

    for name, kind, payload, _ in records:
        if kind != 15 or name != ".maps":
            continue
        for (var_id, _off, _size) in payload:
            (_vname, vkind, target, _voff) = _record(var_id)
            assert vkind == 14, vkind
            if _vname != var_name:
                continue
            (_sname, skind, members, _soff) = _record(target)
            assert skind == 4, skind
            for m_name, m_type, _ in members:
                if m_name == legacy_name:
                    (_pname, pkind, ptarget, _poff) = _record(m_type)
                    assert pkind == 2, pkind
                    (_aname, akind, nelems, aoff) = _record(ptarget)
                    assert akind == 3, akind
                    return aoff + 12 + 8, nelems
                if m_name == modern_name:
                    (_pname, pkind, ptarget, _poff) = _record(m_type)
                    assert pkind == 2, pkind
                    (_iname, ikind, isize, ioff) = _record(ptarget)
                    assert ikind == 1, ikind
                    return ioff + 8, isize
    raise AssertionError(
        "%s bound not found for %s" % (legacy_name, var_name)
    )


def _mutate_value_size(staged_obj, workdir, tag, new_size):
    """Copy a built object with a patched BTF value size."""
    with open(staged_obj, "rb") as handle:
        image = bytearray(handle.read())
    at, old = _member_bound_offset(
        bytes(image), "mojobpf_map0", "value_size", "value"
    )
    assert old != new_size, (old, new_size)
    struct.pack_into("<I", image, at, new_size)
    mutated = os.path.join(workdir, "%s.bpf.o" % tag)
    with open(mutated, "wb") as handle:
        handle.write(bytes(image))
    sizes = object_map_value_sizes(mutated)
    assert sizes.get("mojobpf_map0") == new_size, sizes
    return mutated


def _mutate_key_size(staged_obj, workdir, tag, new_size):
    """Copy a built object with a patched BTF key size."""
    with open(staged_obj, "rb") as handle:
        image = bytearray(handle.read())
    at, old = _member_bound_offset(
        bytes(image), "mojobpf_map0", "key_size", "key"
    )
    assert old != new_size, (old, new_size)
    struct.pack_into("<I", image, at, new_size)
    mutated = os.path.join(workdir, "%s.bpf.o" % tag)
    with open(mutated, "wb") as handle:
        handle.write(bytes(image))
    sizes = object_map_key_sizes(mutated)
    assert sizes.get("mojobpf_map0") == new_size, sizes
    return mutated


def test_classifier_matches_pins():
    check_tools()
    manifest_path, out_dir = write_project(
        CLASSIFIER_SOURCE, "xdp_entry", "classifier_obj", False
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        pins = EXPECTED_PINS["classifier"]
        observed = result.artifacts[0].sha256
        assert observed == pins["object"], (
            "object mismatch: observed %s expected %s"
            % (observed, pins["object"])
        )
        workdir = result.work_dir
        assert workdir is not None
        observed = sha256_file(os.path.join(workdir, "xdp_entry.raw.ll"))
        assert observed == pins["raw_ir"], observed
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_map_roundtrip_matches_pins():
    check_tools()
    manifest_path, out_dir = write_project(
        MAP_SOURCE, "xdp_entry", "roundtrip_obj", True
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        pins = EXPECTED_PINS["map"]
        observed = result.artifacts[0].sha256
        assert observed == pins["object"], (
            "object mismatch: observed %s expected %s"
            % (observed, pins["object"])
        )
        workdir = result.work_dir
        assert workdir is not None
        observed = sha256_file(os.path.join(workdir, "xdp_entry.raw.ll"))
        assert observed == pins["raw_ir"], observed
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_a_missing_null_check_is_for_the_verifier():
    # The kernel refuses this program and names the instruction. The
    # build does not repeat that check.
    check_tools()
    manifest_path, out_dir = write_project(
        UNCHECKED_SOURCE, "xdp_entry", "unchecked_obj", True
    )
    result = build(manifest_path, out_dir)
    assert result.success is True, result.diagnostics
    assert result.diagnostics == ()


def test_mir_frame_slots_empty():
    assert build_module._mir_frame_slots("fixedStack: []\nstack: []\n") == ()


def test_mir_frame_slots_key_value():
    # Real llc key/value records (multi-line): names and sizes
    # come from the records, nothing else is trusted.
    mir = (
        "fixedStack:      []\n"
        "stack:\n"
        "  - { id: 0, name: mojobpf.key, type: default, offset: -4, size: 4, alignment: 4, \n"
        "      stack-id: default, callee-saved-register: '', callee-saved-restored: true, \n"
        "      debug-info-variable: '', debug-info-expression: '', debug-info-location: '' }\n"
        "  - { id: 1, name: mojobpf.value, type: default, offset: -16, size: 8, \n"
        "      alignment: 8, stack-id: default, callee-saved-register: '', callee-saved-restored: true, \n"
        "      debug-info-variable: '', debug-info-expression: '', debug-info-location: '' }\n"
        "body:             |\n"
    )
    assert build_module._mir_frame_slots(mir) == (
        ("mojobpf.key", 4), ("mojobpf.value", 8),
    )


def test_mir_frame_slots_foreign_shape_fails_closed():
    # A foreign slot name, a wrong size, and an unparseable
    # block all fail closed (None): only exact key/value cells
    # pass, and only the gate decides.
    foreign = "stack:\n  - { id: 0, name: spill.tmp, size: 8 }\nbody: |\n"
    assert build_module._mir_frame_slots(foreign) == (
        ("spill.tmp", 8),
    )
    assert build_module._mir_frame_slots("no stack block here\n") is None
    assert build_module._mir_frame_slots("stack:\n  - { id: 0 }\n") is None


def test_cli_build_matches_pin():
    check_tools()
    manifest_path, out_dir = write_project(
        CLASSIFIER_SOURCE, "xdp_entry", "cli_obj", False
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC_DIR + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [
            sys.executable, "-m", "mojobpf.cli", "build",
            "--manifest", manifest_path,
            "--out-dir", out_dir,
            "--adapter", SERVICE,
            "--lockfile", LOCKFILE,
        ],
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=900,
    )
    assert proc.returncode == 0, (
        "cli build exited %d:\n%s\n%s"
        % (proc.returncode, proc.stdout, proc.stderr)
    )
    assert "built " in proc.stdout
    object_path = os.path.join(out_dir, "cli_obj.bpf.o")
    assert os.path.isfile(object_path)
    observed = sha256_file(object_path)
    expected = EXPECTED_PINS["classifier"]["object"]
    assert observed == expected, (
        "cli object mismatch: observed %s expected %s"
        % (observed, expected)
    )


def _tools_of_the_lowering():
    """The mojobpf-lower and opt that the adapter resolves by itself."""
    spec = importlib.util.spec_from_file_location("lower_tools", SERVICE)
    service = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(service)
    return service._resolve_lower()[0], service._resolve_verifier()[0]


def test_build_records_the_lowering_tools():
    check_tools()
    lowerer, opt = _tools_of_the_lowering()
    manifest_path, out_dir = write_project(
        CLASSIFIER_SOURCE, "xdp_entry", "tools_obj", False
    )
    result = build(manifest_path, out_dir)
    assert result.success, result.diagnostics
    recorded = result.provenance
    for path, version, digest, expected in (
        (recorded.lowerer_path, recorded.lowerer_version,
         recorded.lowerer_sha256, lowerer),
        (recorded.opt_path, recorded.opt_version,
         recorded.opt_sha256, opt),
    ):
        assert os.path.samefile(path, expected)
        assert version.startswith("LLVM version "), version
        assert digest == sha256_file(expected)
    with open(os.path.join(out_dir, "tools_obj.evidence.json")) as handle:
        compiler = json.load(handle)["inputs"]["compiler"]
    assert compiler[2:4] == [
        "mojobpf-lower %s %s"
        % (recorded.lowerer_version, recorded.lowerer_sha256),
        "opt %s %s" % (recorded.opt_version, recorded.opt_sha256),
    ]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_unreadable_lowering_tool_is_named_in_the_evidence(monkeypatch):
    check_tools()
    manifest_path, out_dir = write_project(
        CLASSIFIER_SOURCE, "xdp_entry", "mode_obj", False
    )
    lowerer = os.path.join(os.path.dirname(manifest_path), "lowerer")
    shutil.copyfile(_tools_of_the_lowering()[0], lowerer)
    os.chmod(lowerer, 0o111)
    monkeypatch.setenv("MOJOBPF_LOWER", lowerer)
    result = build(manifest_path, out_dir)
    assert result.success, result.diagnostics
    with open(os.path.join(out_dir, "mode_obj.evidence.json")) as handle:
        compiler = json.load(handle)["inputs"]["compiler"]
    assert compiler[2] == (
        "mojobpf-lower %s unknown-sha256" % result.provenance.lowerer_version
    )


def test_lowering_tool_replaced_during_a_build_is_refused(monkeypatch):
    check_tools()
    manifest_path, out_dir = write_project(
        CLASSIFIER_SOURCE, "xdp_entry", "swap_obj", False
    )
    lowerer = os.path.join(os.path.dirname(manifest_path), "lowerer")
    shutil.copyfile(_tools_of_the_lowering()[0], lowerer)
    os.chmod(lowerer, 0o755)
    monkeypatch.setenv("MOJOBPF_LOWER", lowerer)
    real = build_module._run_adapter

    def swap(*args, **kwargs):
        adapted = real(*args, **kwargs)
        with open(lowerer, "ab") as handle:
            handle.write(b"changed")
        return adapted

    monkeypatch.setattr(build_module, "_run_adapter", swap)
    result = build(manifest_path, out_dir)
    assert not result.success
    assert result.diagnostics[-1].code == "MBPF106"
    assert "mojobpf-lower changed while the build ran" in (
        result.diagnostics[-1].explanation
    )
    assert not os.path.isdir(out_dir) or os.listdir(out_dir) == []


def test_spaces_path_matches_pin():
    check_tools()
    manifest_path, out_dir = write_project(
        CLASSIFIER_SOURCE, "xdp_entry", "spaced_obj", False,
        dirname="pr ojéct dir",
    )
    result = build(manifest_path, out_dir)
    assert result.success is True, result.diagnostics
    observed = result.artifacts[0].sha256
    expected = EXPECTED_PINS["classifier"]["object"]
    assert observed == expected, (
        "spaced-path object mismatch: observed %s expected %s"
        % (observed, expected)
    )


def test_changed_counters_build_and_count():
    # The roundtrip that adds two, the packet counter that counts the
    # packets where it should add their bytes, and a tracepoint that adds
    # two for the thread in entry 0.
    check_tools()
    counts = {}
    for name, (manifest_path, out_dir), section, first in (
        ("two_obj", write_project(
            MUTATED_SOURCE, "xdp_entry", "two_obj", True), "xdp", 0),
        ("bytes_obj", write_project(
            COMBINED_MUTATED_SOURCE, "xdp_entry", "bytes_obj", True,
            max_entries=2), "xdp", 0),
        ("trace_obj", write_tracepoint_project(
            TRACEPOINT_COUNT_TWO_SOURCE, "trace_obj"),
         "tracepoint/syscalls/sys_enter_getpid", PID_TGID & 0xFFFFFFFF),
    ):
        result = build(manifest_path, out_dir)
        assert result.success is True, result.diagnostics
        machine = Machine(
            os.path.join(out_dir, name + ".bpf.o"), section=section)
        machine.insert(
            "mojobpf_map0", bytes(4), first.to_bytes(8, "little"))
        for _ in range(3):
            machine.run(bytes(64))
        counts[name] = machine.nonzero("mojobpf_map0")
    assert counts == {
        "two_obj": {0: 6},
        "bytes_obj": {0: 3, 1: 3},
        "trace_obj": {0: PID_TGID & 0xFFFFFFFF, 1: 6},
    }


def test_spill_gate_contract_matches_audit():
    # The gate detects map families with the audit's own lowered
    # callee spellings and enforces the lowering suites' pinned
    # add-immediate multisets; either side drifting breaks this.
    assert tuple(LOWERED_CALLEE_MARKERS) == (
        audit.LOWERED_CALLEE["lookup"],
        audit.LOWERED_CALLEE["update"],
        audit.LOWERED_CALLEE["delete"],
        audit.LOWERED_CALLEE["pid"],
        audit.LOWERED_CALLEE["ktime"],
        audit.LOWERED_CALLEE["cpu"],
        audit.LOWERED_CALLEE["output"],
        audit.LOWERED_CALLEE["reserve"],
        audit.LOWERED_CALLEE["submit"],
        audit.LOWERED_CALLEE["discard"],
        audit.LOWERED_CALLEE["skbload"],
        audit.LOWERED_CALLEE["skbstore"],
    )
    assert list(QUALIFIED_MAP_ADD_IMMS) == [-16, -4, -4, 1]
    assert list(QUALIFIED_COMBINED_ADD_IMMS) == [
        -16, -16, -4, -4, -4, -4, 1, 15,
    ]
    assert list(QUALIFIED_TRACEPOINT_ADD_IMMS) == [-16, -4, -4, -4, 1]
    assert list(QUALIFIED_EVENT_ADD_IMMS) == [
        -64, -64, -62, -60, -56, -52, -48, -40,
        -16, -16, -16,
        -4, -4, -4, -4, -4, -4, -4,
        1, 1, 1,
    ]
    assert list(QUALIFIED_RESERVE_ADD_IMMS) == [
        -16, -16, -16,
        -4, -4, -4, -4, -4, -4, -4,
        1, 1, 1,
    ]
    assert list(QUALIFIED_CORE_ADD_IMMS) == [-4]
    assert list(QUALIFIED_UPROBE_ADD_IMMS) == [-16, -4, -4, -4, 1]
    assert list(QUALIFIED_SKB_ADD_IMMS) == [-4]
    assert list(QUALIFIED_SKB_LOADMAP_ADD_IMMS) == [-16, -4, -4]
    assert QUALIFIED_SHAPE_IMMS[("map", 1)] == QUALIFIED_MAP_ADD_IMMS
    assert (
        QUALIFIED_SHAPE_IMMS[("combined", 2)]
        == QUALIFIED_COMBINED_ADD_IMMS
    )
    assert (
        QUALIFIED_SHAPE_IMMS[("tracepoint", 2)]
        == QUALIFIED_TRACEPOINT_ADD_IMMS
    )
    assert (
        QUALIFIED_SHAPE_IMMS[("event", 4)]
        == QUALIFIED_EVENT_ADD_IMMS
    )
    assert (
        QUALIFIED_SHAPE_IMMS[("core", 1)]
        == QUALIFIED_CORE_ADD_IMMS
    )
    assert (
        QUALIFIED_SHAPE_IMMS[("reserve", 4)]
        == QUALIFIED_RESERVE_ADD_IMMS
    )
    assert (
        QUALIFIED_SHAPE_IMMS[("uprobe", 2)]
        == QUALIFIED_UPROBE_ADD_IMMS
    )
    assert (
        QUALIFIED_SHAPE_IMMS[("skb", 0)]
        == QUALIFIED_SKB_ADD_IMMS
    )
    assert (
        QUALIFIED_SHAPE_IMMS[("skb", 2)]
        == QUALIFIED_SKB_LOADMAP_ADD_IMMS
    )
    assert sorted(QUALIFIED_SHAPE_IMMS) == [
        ("combined", 2),
        ("core", 1),
        ("delete", 1),
        ("delete", 2),
        ("delete", 3),
        ("delete", 4),
        ("event", 4),
        ("map", 1),
        ("map", 2),
        ("map", 3),
        ("map", 4),
        ("reserve", 4),
        ("skb", 0),
        ("skb", 2),
        ("tracepoint", 2),
        ("uprobe", 2),
    ]


def test_the_manifest_sets_the_number_of_entries():
    # Two entries for one key that the source uses.
    check_tools()
    manifest_path, out_dir = write_project(
        MAP_SOURCE, "xdp_entry", "entries_obj", True, max_entries=2,
    )
    result = build(manifest_path, out_dir)
    assert result.success is True, result.diagnostics
    assert object_map_specs(
        os.path.join(out_dir, "entries_obj.bpf.o")
    ) == (("mojobpf_map0", 2, 2),)


def _check_shape_builds(source, entries, map_type, artifact):
    manifest_path, out_dir = write_project(
        source, "xdp_entry", artifact, True,
        max_entries=entries, map_type=map_type,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        object_path = os.path.join(out_dir, artifact + ".bpf.o")
        assert os.path.isfile(object_path)
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_rmw_shapes_build_through_driver():
    # Each multi-pair map-only shape builds end to end with its
    # matching array manifest: audit, adapter, spill gate,
    # inspection, and kind/count reconciliation all pass.
    check_tools()
    for entries, source in sorted(RMW_SOURCES.items()):
        _check_shape_builds(
            source, entries, "array", "rmw%d_obj" % entries
        )


def test_delete_shapes_build_through_driver():
    # Each delete probe builds end to end with its matching
    # array manifest.
    check_tools()
    for entries, source in sorted(DELETE_SOURCES.items()):
        _check_shape_builds(
            source, entries, "array", "delete%d_obj" % entries
        )


def test_percpu_shapes_build_through_driver():
    # A per-CPU pair shape, a delete probe, and the combined
    # workload each build end to end with matching per-CPU
    # manifests; the remaining per-CPU shapes are covered by the
    # structure and kernel suites.
    check_tools()
    _check_shape_builds(
        PERCPU_RMW_SOURCES[4], 4, "percpu_array", "pcpu_rmw4_obj"
    )
    _check_shape_builds(
        PERCPU_DELETE_SOURCES[1], 1, "percpu_array", "pcpu_del1_obj"
    )
    _check_shape_builds(
        PERCPU_COMBINED_SOURCE, 2, "percpu_array", "pcpu_comb_obj"
    )


def test_a_handle_for_another_kind_of_map_is_refused():
    check_tools()
    for source, map_type, template, used in (
        (PERCPU_RMW_SOURCES[4], "array", MANIFEST_TEMPLATE,
         "percpu_array"),
        (HASH_RMW_SOURCES[4], "array", HASH_MANIFEST_TEMPLATE, "hash"),
        (RMW_SOURCES[4], "lru_hash", LRU_MANIFEST_TEMPLATE, "array"),
    ):
        manifest_path, out_dir = write_project(
            source, "xdp_entry", "kind_obj", True, max_entries=4,
            map_type=map_type, template=template,
        )
        result = build(manifest_path, out_dir)
        assert_failure(result, out_dir)
        diagnostic = result.diagnostics[0]
        assert diagnostic.code == "MBPF216", diagnostic
        assert diagnostic.stage == "adapter.audit", diagnostic
        assert "a map of kind %s," % used in diagnostic.explanation
        assert "%r" % "mojobpf_map0" in diagnostic.explanation, diagnostic


def test_verify_gate_percpuhash_profile_refused():
    # The per-CPU-hash profile id refuses at the manifest gate
    # (MBPF101), so a type-5 BTF map can never stage onto the
    # parsed arm through the driver: the refusal lands before
    # any object exists.
    check_tools()
    manifest_path, out_dir = write_project(
        PERCPUHASH_RMW_SOURCES[4], "xdp_entry",
        "crosswire_percpuhash_obj", True,
        max_entries=4, map_type="percpu_hash",
        template=PERCPUHASH_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF101", diagnostic
    assert diagnostic.stage == "profile.resolve", diagnostic
    assert "linux-bpfel-v3-percpu-hash" in diagnostic.explanation, diagnostic


def test_parsed_object_kind_rejects_unreviewed_type():
    # The parsed-arm kind gate (_parsed_object_kind) still
    # refuses BTF map types outside its reviewed table with
    # MBPF216. Per-CPU hash no longer stages through the
    # driver, so the miss path is pinned with a ring-buffer
    # map (type 27, likewise unreviewed) from an honest
    # reserve-profile build.
    check_tools()
    out_dir = tempfile.mkdtemp(prefix="build-unreviewed-kind-")
    result = build(RESERVE_MANIFEST, out_dir)
    assert result.success is True, result.diagnostics
    staged = os.path.join(out_dir, "ringbuf_reserve.bpf.o")
    assert os.path.isfile(staged), staged
    specs = dict(
        (name, map_type)
        for name, map_type, _entries in object_map_specs(staged)
    )
    assert specs, staged
    # The reserve object carries an array companion plus the
    # ring buffer; the ring buffer's type is the unreviewed one.
    unreviewed = sorted(
        name for name, map_type in specs.items()
        if map_type not in PARSED_MAP_TYPE_KINDS
    )
    assert unreviewed, specs
    kind, refusal = _parsed_object_kind(staged, unreviewed[0])
    assert kind is None, kind
    assert refusal is not None and refusal.code == "MBPF216", refusal
    assert refusal.stage == "build.backend", refusal
    assert "no reviewed parsed-route map kind" in refusal.explanation, refusal


def _check_hash_shape_builds(source, entries, artifact):
    manifest_path, out_dir = write_project(
        source, "xdp_entry", artifact, True,
        max_entries=entries, map_type="hash",
        template=HASH_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        object_path = os.path.join(out_dir, artifact + ".bpf.o")
        assert os.path.isfile(object_path)
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_hash_shapes_build_through_driver():
    # Every hash pair shape and every hash delete probe builds end
    # to end with its matching hash manifest: audit, adapter,
    # spill gate, inspection, and kind/count reconciliation all
    # pass under the hash capability profile.
    check_tools()
    for entries, source in sorted(HASH_RMW_SOURCES.items()):
        _check_hash_shape_builds(
            source, entries, "hash_rmw%d_obj" % entries
        )
    for entries, source in sorted(HASH_DELETE_SOURCES.items()):
        _check_hash_shape_builds(
            source, entries, "hash_del%d_obj" % entries
        )


def _check_lru_shape_builds(source, entries, artifact):
    manifest_path, out_dir = write_project(
        source, "xdp_entry", artifact, True,
        max_entries=entries, map_type="lru_hash",
        template=LRU_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        object_path = os.path.join(out_dir, artifact + ".bpf.o")
        assert os.path.isfile(object_path)
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_lru_shapes_build_through_driver():
    # Every LRU pair shape and every LRU delete probe builds end
    # to end with its matching LRU manifest: audit, adapter,
    # spill gate, inspection, and kind/count reconciliation all
    # pass under the LRU capability profile.
    check_tools()
    for entries, source in sorted(LRU_RMW_SOURCES.items()):
        _check_lru_shape_builds(
            source, entries, "lru_rmw%d_obj" % entries
        )
    for entries, source in sorted(LRU_DELETE_SOURCES.items()):
        _check_lru_shape_builds(
            source, entries, "lru_del%d_obj" % entries
        )


def _check_percpuhash_shape_refused(source, entries, artifact):
    manifest_path, out_dir = write_project(
        source, "xdp_entry", artifact, True,
        max_entries=entries, map_type="percpu_hash",
        template=PERCPUHASH_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF101", diagnostic
    assert diagnostic.stage == "profile.resolve", diagnostic
    assert "linux-bpfel-v3-percpu-hash" in diagnostic.explanation, diagnostic


def test_percpuhash_shapes_refused_through_driver():
    # Every per-CPU-hash pair shape and every per-CPU-hash
    # delete probe refuses at the manifest gate: the profile
    # id is unclaimed, so no per-CPU-hash manifest builds.
    check_tools()
    for entries, source in sorted(PERCPUHASH_RMW_SOURCES.items()):
        _check_percpuhash_shape_refused(
            source, entries, "percpuhash_rmw%d_obj" % entries
        )
    for entries, source in sorted(PERCPUHASH_DELETE_SOURCES.items()):
        _check_percpuhash_shape_refused(
            source, entries, "percpuhash_del%d_obj" % entries
        )


def test_percpuhash_kind_mismatch_rejected():
    # A per-CPU-hash pair program paired with an array manifest
    # refuses at the manifest gate (MBPF101): the profile id is
    # unclaimed, so kind reconciliation is never reached.
    check_tools()
    manifest_path, out_dir = write_project(
        PERCPUHASH_RMW_SOURCES[4], "xdp_entry",
        "percpuhash_kind_mismatch_obj",
        True, max_entries=4, map_type="array",
        template=PERCPUHASH_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF101", diagnostic
    assert diagnostic.stage == "profile.resolve", diagnostic
    assert "linux-bpfel-v3-percpu-hash" in diagnostic.explanation, diagnostic


def test_array_program_percpuhash_manifest_rejected():
    # An array pair program paired with a per-CPU-hash manifest
    # never builds: the profile id refuses at the manifest gate
    # (MBPF101) before routing or contract comparison.
    check_tools()
    manifest_path, out_dir = write_project(
        RMW_SOURCES[4], "xdp_entry", "array_percpuhash_mismatch_obj",
        True, max_entries=4, map_type="percpu_hash",
        template=PERCPUHASH_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF101", diagnostic
    assert diagnostic.stage == "profile.resolve", diagnostic
    assert "linux-bpfel-v3-percpu-hash" in diagnostic.explanation, diagnostic


def test_core_value_size_mismatch_refused():
    check_tools()
    core_manifest_path, core_out = write_core_project("core_value_obj")
    core_result = build(core_manifest_path, core_out, save_temps=True)
    try:
        assert core_result.success is True, core_result.diagnostics
        assert core_result.work_dir is not None
        staged = os.path.join(core_result.work_dir, "xdp_entry.bpf.o")
        adapted = os.path.join(
            core_result.work_dir, "xdp_entry.adapter", "adapted.ll"
        )
        assert os.path.isfile(staged), staged
        assert os.path.isfile(adapted), adapted
        manifest = parse_manifest(core_manifest_path)
        assert manifest.target.core
        program = manifest.programs[0]
        assert _verify_gate_outcome(
            manifest, program, staged, adapted, "lane-a"
        ) == []
        mutated = _mutate_value_size(
            staged, core_result.work_dir, "core_mut8", 8
        )
        outcome = _verify_gate_outcome(
            manifest, manifest.programs[0], mutated, adapted,
            "lane-a",
        )
        assert [item.code for item in outcome] == ["MBPF216"], outcome
        assert "map value" in outcome[0].explanation, outcome[0]
    finally:
        if core_result.work_dir is not None:
            shutil.rmtree(core_result.work_dir, ignore_errors=True)


def test_the_object_must_match_the_manifest():
    # An honest build cannot get here, so the object or the manifest
    # changes after the build.
    check_tools()
    manifest_path, out_dir = write_project(
        MAP_SOURCE, "xdp_entry", "match_obj", True, max_entries=1,
    )
    result = build(manifest_path, out_dir)
    assert result.success is True, result.diagnostics
    built = os.path.join(out_dir, "match_obj.bpf.o")
    entry = parse_manifest(manifest_path).maps[0]
    names = {entry.name}

    def problem(path, **changes):
        changed = SimpleNamespace(
            maps=(dataclasses.replace(entry, **changes),))
        return object_problem(path, manifest_maps(changed, names), "manifest")

    assert problem(built) is None
    for wrong in (
        problem(_mutate_key_size(built, out_dir, "key8", 8)),
        problem(_mutate_value_size(built, out_dir, "value16", 16)),
        problem(built, map_type="hash"),
        problem(built, max_entries=2),
    ):
        assert wrong is not None and wrong.code == "MBPF216", wrong


def test_core_key_size_mismatch_refused():
    check_tools()
    core_manifest_path, core_out = write_core_project("core_key_obj")
    core_result = build(core_manifest_path, core_out, save_temps=True)
    try:
        assert core_result.success is True, core_result.diagnostics
        assert core_result.work_dir is not None
        staged = os.path.join(core_result.work_dir, "xdp_entry.bpf.o")
        adapted = os.path.join(
            core_result.work_dir, "xdp_entry.adapter", "adapted.ll"
        )
        manifest = parse_manifest(core_manifest_path)
        assert manifest.target.core
        program = manifest.programs[0]
        assert _verify_gate_outcome(
            manifest, program, staged, adapted, "lane-a"
        ) == []
        mutated = _mutate_key_size(
            staged, core_result.work_dir, "core_key8", 8
        )
        outcome = _verify_gate_outcome(
            manifest, manifest.programs[0], mutated, adapted,
            "lane-a",
        )
        assert [item.code for item in outcome] == ["MBPF216"], outcome
        assert "map key" in outcome[0].explanation, outcome[0]
    finally:
        if core_result.work_dir is not None:
            shutil.rmtree(core_result.work_dir, ignore_errors=True)


def test_mismatched_entry_section_refused_through_driver():
    # The entry of the manifest is not in the source.
    check_tools()
    manifest_path, out_dir = write_project(
        CLASSIFIER_SOURCE, "trace_entry", "section_mismatch_obj",
        False, template=TRACEPOINT_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF302", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic
    assert "xdp_entry" in diagnostic.explanation, diagnostic


def test_gate_compares_emitted_section_to_manifest_program():
    # The gate runs directly: a genuine classifier object passes
    # under its own program but refuses under a tracepoint or
    # uprobe program, each with MBPF216.
    check_tools()
    manifest_path, out_dir = write_project(
        CLASSIFIER_SOURCE, "xdp_entry", "section_probe_obj", False,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert result.work_dir is not None
        staged = os.path.join(result.work_dir, "xdp_entry.bpf.o")
        adapted = os.path.join(
            result.work_dir, "xdp_entry.adapter", "adapted.ll"
        )
        assert os.path.isfile(staged), staged
        assert os.path.isfile(adapted), adapted
        manifest = parse_manifest(manifest_path)
        program = manifest.programs[0]
        assert _verify_gate_outcome(
            manifest, program, staged, adapted, "parsed"
        ) == []
        trace_path, _ = write_project(
            CLASSIFIER_SOURCE, "trace_entry", "section_trace",
            False, template=TRACEPOINT_MANIFEST_TEMPLATE,
        )
        trace_manifest = parse_manifest(trace_path)
        outcome = _verify_gate_outcome(
            trace_manifest, trace_manifest.programs[0],
            staged, adapted, "parsed",
        )
        assert [item.code for item in outcome] == [
            "MBPF216"
        ], outcome
        uprobe_path, _ = write_project(
            CLASSIFIER_SOURCE, "uprobe_entry", "section_uprobe",
            False, template=UPROBE_MANIFEST_TEMPLATE,
        )
        uprobe_manifest = parse_manifest(uprobe_path)
        outcome = _verify_gate_outcome(
            uprobe_manifest, uprobe_manifest.programs[0],
            staged, adapted, "parsed",
        )
        assert [item.code for item in outcome] == [
            "MBPF216"
        ], outcome
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_bytes4096_outside_core_refused_through_driver():
    # The value slot has 8 bytes, so an update would read past it.
    check_tools()
    core_plain = CORE_MANIFEST_TEMPLATE.replace(
        "core = true", "core = false"
    )
    manifest_path, out_dir = write_project(
        MAP_SOURCE, "xdp_entry", "bytes4096_single_obj", False,
        template=core_plain,
    )
    with open(manifest_path, "a", encoding="utf-8") as handle:
        handle.write(
            "[[maps]]\n"
            'name = "mojobpf_map0"\n'
            'map_type = "array"\n'
            'key_type = "u32"\n'
            'value_type = "bytes4096"\n'
            "max_entries = 1\n"
        )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF314", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic
    assert "4096 bytes" in diagnostic.explanation, diagnostic


def test_bytes4096_pair_member_outside_core_refused():
    # The value slot has 8 bytes, so an update would read past it.
    check_tools()
    parent = tempfile.mkdtemp(prefix="build-bytes4096-pair-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    example = os.path.join(
        REPO_ROOT, "examples", "tracepoint_events"
    )
    for name in os.listdir(example):
        source = os.path.join(example, name)
        if os.path.isfile(source):
            shutil.copyfile(source, os.path.join(root, name))
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "r", encoding="utf-8") as handle:
        text = handle.read()
    text = text.replace(
        'profile = "linux-bpfel-v3"',
        'profile = "linux-bpfel-v3-core"',
    )
    text = text.replace(
        'value_type = "u64"', 'value_type = "bytes4096"', 1
    )
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(text)
    result = build(manifest_path, os.path.join(root, "out"))
    assert_failure(result, os.path.join(root, "out"))
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF314", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic
    assert "4096 bytes" in diagnostic.explanation, diagnostic


def test_sdk_package_root_resolves():
    # A bare `from mojobpf import packet` yields the `mojobpf`
    # root, which the packaged SDK provides as a directory; it
    # resolves as an SDK module (previously missed, so the -I
    # gate dropped the SDK include and the build failed).
    sdk_dir = _sdk_dir()
    assert _resolves_to_sdk("mojobpf", sdk_dir) is True
    assert _resolves_to_sdk("mojobpf.packet", sdk_dir) is True
    assert _resolves_to_sdk("std.ffi", sdk_dir) is False
    assert _resolves_to_sdk("no_such_package_xyz", sdk_dir) is False


def test_discover_imports_seals_package_children():
    # A bare `from pkg import child` names the `pkg` root, which
    # resolves to a package directory: the seal captures the
    # package init plus every child module (previously the whole
    # import dropped out of the sealed set).
    parent = tempfile.mkdtemp(prefix="build-seal-pkg-")
    manifest_dir = os.path.join(parent, "proj")
    package_dir = os.path.join(manifest_dir, "pkg")
    os.makedirs(package_dir)
    init_path = os.path.join(package_dir, "__init__.mojo")
    child_path = os.path.join(package_dir, "child.mojo")
    other_path = os.path.join(package_dir, "other.mojo")
    with open(init_path, "w", encoding="utf-8") as handle:
        handle.write("# package init\n")
    with open(child_path, "w", encoding="utf-8") as handle:
        handle.write("# child module\n")
    with open(other_path, "w", encoding="utf-8") as handle:
        handle.write("# sibling module\n")
    source_path = os.path.join(manifest_dir, "prog.mojo")
    with open(source_path, "w", encoding="utf-8") as handle:
        handle.write("from pkg import child\n")
    discovered = _discover_imports(
        (source_path,), manifest_dir, _sdk_dir()
    )
    assert discovered == tuple(sorted([
        os.path.realpath(init_path),
        os.path.realpath(child_path),
        os.path.realpath(other_path),
    ])), discovered


_NESTED_SEAL_COUNTER = '''\
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
from pkg import nested
from std.sys import inlined_assembly


@fieldwise_init
struct XdpMd(ImplicitlyCopyable):
    var data: UInt32
    var data_end: UInt32


@export
def xdp_entry(ctx: MutPointer[XdpMd, MutAnyOrigin]) abi("C") -> Int32:
    var words = ctx.unsafe_bitcast[UInt32]()
    var data = words[unsafe_offset=0]
    var data_end = words[unsafe_offset=1]
    if UInt64(data) + 15 > UInt64(data_end):
        return Int32(2)
    var pkt = inlined_assembly[
        "", MutPointer[UInt8, MutAnyOrigin], constraints="=r,0", has_side_effect=False
    ](Int(data))
    var eth_last = pkt[unsafe_offset=14]
    if nested.predicate(eth_last):
        return Int32(1)
    return Int32(2)
'''

_NESTED_SEAL_PREDICATE = '''\
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
@inline(.always)
def predicate(flag: UInt8) -> Bool:
    return (flag & %d) == %d
'''


def _evidence_cache_key(doc):
    """Recompute the v6 cache key from a sidecar's inputs mapping."""
    inputs = doc["inputs"]

    def _one(entry):
        return HashedFile(
            path=entry["path"], sha256=entry["sha256"],
            size=entry["size"],
        )

    return cache_key(
        CacheInputs(
            source=tuple(_one(e) for e in inputs["source"]),
            imports=tuple(_one(e) for e in inputs["imports"]),
            sdk=tuple(_one(e) for e in inputs["sdk"]),
            manifest=_one(inputs["manifest"]),
            compiler=tuple(inputs["compiler"]),
            flags=tuple(inputs["flags"]),
            profile_id=inputs["profile_id"],
            profile_sha256=inputs["profile_sha256"],
            adapter=tuple(inputs["adapter"]),
            tool_version=inputs["tool_version"],
            sdk_version=inputs["sdk_version"],
        )
    )


def test_nested_package_input_changes_the_seal_and_cache_key():
    # End to end: `from pkg import nested` resolves through
    # `pkg/nested/__init__.mojo`, so changing that nested predicate
    # must change the sealed imports and the v4 cache key (the seal
    # previously covered only direct package children, leaving the
    # key identical while the object changed).
    check_tools()
    parent = tempfile.mkdtemp(prefix="build-seal-nested-")
    root = os.path.join(parent, "proj")
    os.makedirs(os.path.join(root, "pkg", "nested"))
    with open(
        os.path.join(root, "counter.mojo"), "w", encoding="utf-8"
    ) as handle:
        handle.write(_NESTED_SEAL_COUNTER)
    with open(
        os.path.join(root, "pkg", "__init__.mojo"), "w",
        encoding="utf-8",
    ) as handle:
        handle.write(
            "# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception\n"
        )
    nested_path = os.path.join(root, "pkg", "nested", "__init__.mojo")
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(
            MANIFEST_TEMPLATE.format(
                project="nested-seal-proj", artifact="nested_seal_obj",
                source="counter.mojo", entry="xdp_entry",
                maps="",
            )
        )

    def _build_with_mask(mask, out_name):
        with open(nested_path, "w", encoding="utf-8") as handle:
            handle.write(_NESTED_SEAL_PREDICATE % (mask, mask))
        out_dir = os.path.join(root, out_name)
        result = build(manifest_path, out_dir)
        assert result.success is True, result.diagnostics
        with open(
            os.path.join(out_dir, "nested_seal_obj.evidence.json"),
            encoding="utf-8",
        ) as handle:
            doc = json.load(handle)
        return doc, sha256_file(
            os.path.join(out_dir, "nested_seal_obj.bpf.o")
        )

    doc1, obj1 = _build_with_mask(1, "out1")
    doc2, obj2 = _build_with_mask(2, "out2")
    # The nested input genuinely shapes the artifact: the two
    # objects must differ, or the key comparison below is vacuous.
    assert obj1 != obj2, (obj1, obj2)
    imports1 = [e["path"] for e in doc1["inputs"]["imports"]]
    imports2 = [e["path"] for e in doc2["inputs"]["imports"]]
    assert "pkg/nested/__init__.mojo" in imports1, imports1
    assert "pkg/nested/__init__.mojo" in imports2, imports2
    assert _evidence_cache_key(doc1) != _evidence_cache_key(doc2)


def test_bare_sdk_import_builds_through_driver():
    # End to end: a map-less classifier spelling its SDK import
    # in the bare package-root form builds (the -I gate sees
    # the SDK import).
    check_tools()
    parent = tempfile.mkdtemp(prefix="build-bare-import-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    classifier = os.path.join(
        REPO_ROOT, "examples", "packet_classifier",
        "classifier.mojo",
    )
    with open(classifier, "r", encoding="utf-8") as handle:
        text = handle.read()
    lines = []
    skipping = False
    for line in text.splitlines(keepends=True):
        if line.startswith("from mojobpf.packet import ("):
            skipping = True
            lines.append("from mojobpf import packet\n")
            continue
        if skipping:
            if line.strip() == ")":
                skipping = False
            continue
        lines.append(line)
    assert skipping is False
    text = "".join(lines)
    for name in (
        "XdpCtx", "packet_short", "packet_base", "packet_addr",
        "load_u8", "XDP_PASS", "XDP_DROP",
    ):
        text = text.replace(name, "packet." + name)
    with open(
        os.path.join(root, "classifier.mojo"), "w", encoding="utf-8"
    ) as handle:
        handle.write(text)
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(
            MANIFEST_TEMPLATE.format(
                project="bare-import-proj", artifact="bare_import",
                source="classifier.mojo", entry="xdp_entry",
                maps="",
            )
        )
    result = build(manifest_path, os.path.join(root, "out"))
    assert result.success is True, result.diagnostics


def test_percpuhash_mixed_kind_rejected_through_driver():
    # Array and per-CPU-hash handle loads in one program refuse
    # at the manifest gate (MBPF101): the profile id is
    # unclaimed, so the adapter audit is never reached.
    check_tools()
    manifest_path, out_dir = write_project(
        PERCPUHASH_MIXED_SOURCE, "xdp_entry",
        "percpuhash_mixed_kind_obj", True,
        max_entries=1, map_type="percpu_hash",
        template=PERCPUHASH_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF101", diagnostic
    assert diagnostic.stage == "profile.resolve", diagnostic
    assert "linux-bpfel-v3-percpu-hash" in diagnostic.explanation, diagnostic


def test_getnext_attempt_rejected_through_driver():
    # The kernel offers no `map_get_next_key`-style helper and
    # `for_each_map_elem` is outside the subset's scope, so the
    # long-spelled attempt is refused at the adapter audit with
    # MBPF303 before any object exists.
    check_tools()
    manifest_path, out_dir = write_project(
        GETNEXT_ATTEMPT_SOURCE, "xdp_entry", "getnext_obj", True,
        max_entries=1,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF303", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic


def test_sdk_importing_classifier_builds():
    # No maps declared, but the source imports SDK modules: the
    # driver passes -I on the import scan, seals the SDK inputs,
    # and records coherent flags. Without the scan gate the
    # frontend fails for the missing SDK import path.
    check_tools()
    manifest_path, out_dir = write_project(
        SDK_CLASSIFIER_SOURCE, "xdp_entry", "sdk_classifier_obj", False
    )
    result = build(manifest_path, out_dir)
    assert result.success is True, result.diagnostics
    assert [item.role for item in result.artifacts] == [
        "object", "evidence",
    ]
    frontend = [
        record for record in result.commands
        if record.stage == "build.frontend"
    ]
    assert len(frontend) == 1
    argv = list(frontend[0].argv)
    assert argv[1:4] == ["build", "--emit", "llvm"], argv
    assert "-I" in argv, (
        "SDK-importing build must pass -I: %r" % (argv,)
    )
    with open(
        os.path.join(out_dir, "sdk_classifier_obj.evidence.json"),
        encoding="utf-8",
    ) as handle:
        doc = json.load(handle)
    assert "-I" in doc["inputs"]["flags"], doc["inputs"]["flags"]
    assert doc["inputs"]["sdk"], (
        "SDK inputs must be sealed when -I is passed"
    )
    object_path = os.path.join(out_dir, "sdk_classifier_obj.bpf.o")
    assert os.path.isfile(object_path)


def test_invalid_source_fails_with_frontend_diagnostic():
    check_tools()
    manifest_path, out_dir = write_project(
        BAD_SOURCE, "xdp_entry", "bad_obj", False
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF106", diagnostic
    assert diagnostic.stage == "build.frontend", diagnostic
    frontend = [
        record for record in result.commands
        if record.stage == "build.frontend"
    ]
    assert len(frontend) == 1
    assert frontend[0].exit_code != 0


def test_tracepoint_matches_pins():
    check_tools()
    manifest_path, out_dir = write_tracepoint_project(
        TRACEPOINT_SOURCE, "tracepoint_obj"
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        pins = EXPECTED_PINS["tracepoint"]
        observed = result.artifacts[0].sha256
        assert observed == pins["object"], (
            "object mismatch: observed %s expected %s"
            % (observed, pins["object"])
        )
        workdir = result.work_dir
        assert workdir is not None
        observed = sha256_file(os.path.join(workdir, "trace_entry.raw.ll"))
        assert observed == pins["raw_ir"], observed
        with open(
            os.path.join(workdir, "trace_entry.raw.ll"),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "tracepoint"
        with open(
            os.path.join(out_dir, "tracepoint_obj.evidence.json"),
            encoding="utf-8",
        ) as handle:
            evidence = json.load(handle)
        assert "ir-adapter(general)" in evidence["transforms"], (
            evidence["transforms"]
        )
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_tracepoint_example_manifest_builds():
    # The committed example manifest builds as-is through
    # build_project and reproduces the pinned object, so the
    # example cannot drift from the qualified route.
    check_tools()
    out_dir = tempfile.mkdtemp(prefix="build-tracepoint-example-")
    result = build(TRACEPOINT_MANIFEST, out_dir)
    assert result.success is True, result.diagnostics
    object_path = os.path.join(out_dir, "tracepoint_counter.bpf.o")
    assert os.path.isfile(object_path)
    observed = sha256_file(object_path)
    expected = EXPECTED_PINS["tracepoint"]["object"]
    assert observed == expected, (
        "example object mismatch: observed %s expected %s"
        % (observed, expected)
    )


def test_reserve_example_manifest_builds():
    # The committed reservation example manifest builds as-is
    # through build_project and reproduces the pinned object, so
    # the example cannot drift from the qualified route (audit,
    # adapter, reservation profile, spill gate, inspection, and
    # pair reconciliation all run on the driver path).
    check_tools()
    out_dir = tempfile.mkdtemp(prefix="build-reserve-example-")
    result = build(RESERVE_MANIFEST, out_dir)
    assert result.success is True, result.diagnostics
    object_path = os.path.join(out_dir, "ringbuf_reserve.bpf.o")
    assert os.path.isfile(object_path)
    observed = sha256_file(object_path)
    expected = EXPECTED_PINS["reserve"]["object"]
    assert observed == expected, (
        "example object mismatch: observed %s expected %s"
        % (observed, expected)
    )


def test_subprog_example_manifest_builds():
    # The committed subprogram example manifest builds as-is
    # through build_project and reproduces the pinned object
    # (DECISION_OBJECT_HASH in tests/elf/test_subprog_struct.py),
    # so the driver path and the direct path agree byte-exact.
    check_tools()
    out_dir = tempfile.mkdtemp(prefix="build-subprog-example-")
    result = build(SUBPROG_MANIFEST, out_dir)
    assert result.success is True, result.diagnostics
    object_path = os.path.join(out_dir, "subprog_decision.bpf.o")
    assert os.path.isfile(object_path)
    observed = sha256_file(object_path)
    expected = EXPECTED_PINS["subprog"]["object"]
    assert observed == expected, (
        "example object mismatch: observed %s expected %s"
        % (observed, expected)
    )


def test_hash_example_manifest_builds():
    # The committed hash example manifest builds as-is through
    # build_project and reproduces the pinned object, so the
    # example cannot drift from the qualified route. Post-flip
    # the pin tracks parsed bytes (a stability pin); Lane-A
    # equivalence lives one level down (helper imms, BTF kind
    # and count, kernel suites).
    check_tools()
    out_dir = tempfile.mkdtemp(prefix="build-hash-example-")
    result = build(HASH_MANIFEST, out_dir)
    assert result.success is True, result.diagnostics
    object_path = os.path.join(out_dir, "hash_counter.bpf.o")
    assert os.path.isfile(object_path)
    observed = sha256_file(object_path)
    expected = EXPECTED_PINS["hash"]["object"]
    assert observed == expected, (
        "example object mismatch: observed %s expected %s"
        % (observed, expected)
    )


def test_tracepoint_entry_pair_mismatch_rejected():
    # A tracepoint pair under the XDP entry root fails entry/pair
    # reconciliation with MBPF217 before anything compiles.
    check_tools()
    manifest_path, out_dir = write_tracepoint_project(
        TRACEPOINT_SOURCE, "tracepoint_pair_obj", entry="xdp_entry"
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF217", diagnostic
    assert diagnostic.stage == "build.setup", diagnostic
    assert "xdp_entry" in diagnostic.explanation, diagnostic
    assert result.commands == ()
    assert result.artifacts == ()


def test_event_matches_pins():
    check_tools()
    manifest_path, out_dir = write_event_project(
        EVENT_SOURCE, "event_obj"
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        pins = EXPECTED_PINS["event"]
        observed = result.artifacts[0].sha256
        assert observed == pins["object"], (
            "object mismatch: observed %s expected %s"
            % (observed, pins["object"])
        )
        workdir = result.work_dir
        assert workdir is not None
        observed = sha256_file(os.path.join(workdir, "trace_entry.raw.ll"))
        assert observed == pins["raw_ir"], observed
        with open(
            os.path.join(workdir, "trace_entry.raw.ll"),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "event"
        with open(
            os.path.join(out_dir, "event_obj.evidence.json"),
            encoding="utf-8",
        ) as handle:
            evidence = json.load(handle)
        assert "ir-adapter(general)" in evidence["transforms"], (
            evidence["transforms"]
        )
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_event_small_matches_pins():
    # The small-ring twin builds parsed and reproduces its
    # pins; both ring sizes share the parsed spill row.
    check_tools()
    manifest_path, out_dir = write_event_project(
        EVENT_SMALL_SOURCE, "event_small_obj", ring_size=4096
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        pins = EXPECTED_PINS["event_small"]
        observed = result.artifacts[0].sha256
        assert observed == pins["object"], (
            "object mismatch: observed %s expected %s"
            % (observed, pins["object"])
        )
        workdir = result.work_dir
        assert workdir is not None
        observed = sha256_file(os.path.join(workdir, "trace_entry.raw.ll"))
        assert observed == pins["raw_ir"], observed
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_event_example_manifest_builds():
    # The committed example manifest builds as-is through
    # build_project and reproduces the pinned object, so the
    # example cannot drift from the qualified route.
    check_tools()
    parent = tempfile.mkdtemp(prefix="build-event-example-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    staged = os.path.join(root, "emitter.mojo")
    shutil.copyfile(EVENT_SOURCE, staged)
    shutil.copyfile(
        EVENT_MANIFEST, os.path.join(root, "mojobpf.toml")
    )
    out_dir = os.path.join(root, "out")
    result = build(
        os.path.join(root, "mojobpf.toml"), out_dir
    )
    assert result.success is True, result.diagnostics
    observed = result.artifacts[0].sha256
    assert observed == EXPECTED_PINS["event"]["object"], (
        "object mismatch: observed %s expected %s"
        % (observed, EXPECTED_PINS["event"]["object"])
    )


def test_event_ring_size_mismatch_rejected():
    # An event program paired with a manifest naming the other
    # ring size: the size in the source must be the declared one.
    check_tools()
    manifest_path, out_dir = write_event_project(
        EVENT_SOURCE, "event_ring_obj", ring_size=4096
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF216", diagnostic
    assert "4096 bytes" in diagnostic.explanation, diagnostic


def _check_subprog_shape_builds(source, artifact):
    manifest_path, out_dir = write_project(
        source, "xdp_entry", artifact, False,
        template=SUBPROG_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        object_path = os.path.join(out_dir, artifact + ".bpf.o")
        assert os.path.isfile(object_path)
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_subprog_shapes_build_through_driver():
    # Both definition orders build end to end under the
    # subprogram capability profile: audit, adapter, spill gate
    # (classifier path), inspection, and reconciliation all pass.
    check_tools()
    _check_subprog_shape_builds(SUBPROG_SOURCE, "subprog_decision_obj")
    _check_subprog_shape_builds(
        SUBPROG_ENTRY_FIRST_SOURCE, "subprog_entry_first_obj"
    )


def test_subprog_base_profile_refused():
    # Only the subprogram profile has calls between BPF functions.
    check_tools()
    manifest_path, out_dir = write_project(
        SUBPROG_SOURCE, "xdp_entry", "subprog_base_obj", False,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    codes = [item.code for item in result.diagnostics]
    assert codes == ["MBPF302"], result.diagnostics
    diagnostic = result.diagnostics[0]
    assert diagnostic.stage == "adapter.audit", diagnostic
    assert "no calls between BPF functions" in diagnostic.explanation, diagnostic


def test_uprobe_matches_pins():
    check_tools()
    manifest_path, out_dir = write_uprobe_project(
        UPROBE_SOURCE, "uprobe_obj"
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        pins = EXPECTED_PINS["uprobe"]
        observed = result.artifacts[0].sha256
        assert observed == pins["object"], (
            "object mismatch: observed %s expected %s"
            % (observed, pins["object"])
        )
        workdir = result.work_dir
        assert workdir is not None
        observed = sha256_file(os.path.join(workdir, "uprobe_entry.raw.ll"))
        assert observed == pins["raw_ir"], observed
        with open(
            os.path.join(workdir, "uprobe_entry.raw.ll"),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "uprobe"
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_uprobe_example_manifest_builds():
    # The committed uprobe example manifest builds as-is through
    # build_project and reproduces the pinned object, so the
    # example cannot drift from the qualified route (audit,
    # adapter, uprobe profile, spill gate, inspection, and pair
    # reconciliation all run on the driver path).
    check_tools()
    out_dir = tempfile.mkdtemp(prefix="build-uprobe-example-")
    result = build(UPROBE_MANIFEST, out_dir)
    assert result.success is True, result.diagnostics
    object_path = os.path.join(out_dir, "uprobe_counter.bpf.o")
    assert os.path.isfile(object_path)
    observed = sha256_file(object_path)
    expected = EXPECTED_PINS["uprobe"]["object"]
    assert observed == expected, (
        "example object mismatch: observed %s expected %s"
        % (observed, expected)
    )


def test_uprobe_mutant_builds_through_driver():
    # The inverted mutant builds end to end under the uprobe
    # capability profile with distinct object bytes.
    check_tools()
    manifest_path, out_dir = write_uprobe_project(
        UPROBE_MUTANT_SOURCE, "uprobe_mutant_obj"
    )
    result = build(manifest_path, out_dir)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        object_path = os.path.join(out_dir, "uprobe_mutant_obj.bpf.o")
        assert os.path.isfile(object_path)
        observed = sha256_file(object_path)
        assert observed != EXPECTED_PINS["uprobe"]["object"]
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_uprobe_wrong_pair_refused_through_driver():
    # The uprobe counter under the XDP pair fails build setup:
    # uprobe_entry pins ("uprobe", "uprobe"), so no build runs.
    check_tools()
    manifest_path, out_dir = write_uprobe_project(
        UPROBE_SOURCE, "uprobe_pair_obj", pair=("xdp", "xdp")
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF217", diagnostic
    assert diagnostic.stage == "build.setup", diagnostic
    assert "uprobe_entry" in diagnostic.explanation, diagnostic
    assert result.commands == ()
    assert result.artifacts == ()


def test_subprog_recursion_refused_through_driver():
    # The recursive attempt is refused at the adapter audit with
    # MBPF312 before any object exists, carrying the offending
    # source line.
    check_tools()
    manifest_path, out_dir = write_project(
        SUBPROG_RECURSION_SOURCE, "xdp_entry", "subprog_rec_obj",
        False, template=SUBPROG_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF312", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic
    assert diagnostic.location is not None, diagnostic
    assert "subprog_recursion_attempt.mojo" in diagnostic.location, (
        diagnostic
    )


def test_core_matches_pins():
    check_tools()
    manifest_path, out_dir = write_core_project("core_obj")
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        pins = EXPECTED_PINS["core"]
        observed = result.artifacts[0].sha256
        assert observed == pins["object"], (
            "object mismatch: observed %s expected %s"
            % (observed, pins["object"])
        )
        workdir = result.work_dir
        assert workdir is not None
        for key, relpath in (
            ("raw_ir", "xdp_entry.raw.ll"),
            ("adapted_ir", os.path.join("xdp_entry.adapter",
                                        "adapted.ll")),
        ):
            observed = sha256_file(os.path.join(workdir, relpath))
            assert observed == pins[key], (
                "%s mismatch: observed %s expected %s"
                % (key, observed, pins[key])
            )
        with open(
            os.path.join(workdir, "xdp_entry.raw.ll"),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "core"
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def _check_skb_pins(entry, pins_key, artifact):
    manifest_path, out_dir = {
        "skb_socket": lambda: write_skb_project(
            SOCKET_SOURCE, "socket_entry", "socket", "socket",
            artifact),
        "skb_store": lambda: write_skb_project(
            TC_STORE_SOURCE, "tc_entry", "tc", "classifier",
            artifact),
        "skb_loadmap": lambda: write_skb_project(
            TC_LOADMAP_SOURCE, "tc_entry", "tc", "classifier",
            artifact, maps=SKB_MAPS_BLOCK_TWO),
    }[pins_key]()
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        pins = EXPECTED_PINS[pins_key]
        observed = result.artifacts[0].sha256
        assert observed == pins["object"], (
            "object mismatch: observed %s expected %s"
            % (observed, pins["object"])
        )
        workdir = result.work_dir
        assert workdir is not None
        observed = sha256_file(
            os.path.join(workdir, "%s.raw.ll" % entry))
        assert observed == pins["raw_ir"], observed
        with open(
            os.path.join(workdir, "%s.raw.ll" % entry),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "skb"
        with open(
            os.path.join(out_dir, "%s.evidence.json" % artifact),
            encoding="utf-8",
        ) as handle:
            evidence = json.load(handle)
        assert "ir-adapter(general)" in evidence["transforms"], (
            evidence["transforms"]
        )
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_skb_socket_matches_pins():
    check_tools()
    _check_skb_pins(
        "socket_entry", "skb_socket", "socket_obj",
    )


def test_skb_store_matches_pins():
    check_tools()
    _check_skb_pins(
        "tc_entry", "skb_store", "store_obj",
    )


def test_skb_loadmap_matches_pins():
    check_tools()
    _check_skb_pins(
        "tc_entry", "skb_loadmap", "loadmap_obj",
    )


def test_socket_example_manifest_builds():
    # The committed example manifest builds as-is through
    # build_project and reproduces the pinned object, so the
    # example cannot drift from the qualified route.
    check_tools()
    out_dir = tempfile.mkdtemp(prefix="build-socket-example-")
    result = build(SOCKET_MANIFEST, out_dir)
    assert result.success is True, result.diagnostics
    object_path = os.path.join(out_dir, "socket_classifier.bpf.o")
    assert os.path.isfile(object_path)
    assert sha256_file(object_path) == (
        EXPECTED_PINS["skb_socket"]["object"]
    )


_SNAPSHOT_COMMA_COUNTER = '''\
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
import pred_a, pred_b
from std.sys import inlined_assembly


@fieldwise_init
struct XdpMd(ImplicitlyCopyable):
    var data: UInt32
    var data_end: UInt32


@export
def xdp_entry(ctx: MutPointer[XdpMd, MutAnyOrigin]) abi("C") -> Int32:
    var words = ctx.unsafe_bitcast[UInt32]()
    var data = words[unsafe_offset=0]
    var data_end = words[unsafe_offset=1]
    if UInt64(data) + 15 > UInt64(data_end):
        return Int32(2)
    var pkt = inlined_assembly[
        "", MutPointer[UInt8, MutAnyOrigin], constraints="=r,0", has_side_effect=False
    ](Int(data))
    var eth_last = pkt[unsafe_offset=14]
    if pred_a.predicate(eth_last) and pred_b.predicate(eth_last):
        return Int32(1)
    return Int32(2)
'''

_SNAPSHOT_COMMA_PREDICATE = '''\
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
@inline(.always)
def predicate(flag: UInt8) -> Bool:
    return (flag & %d) == %d
'''


def test_snapshot_comma_import_end_to_end():
    # End to end with the pinned compiler: `import pred_a,
    # pred_b` consumes both helpers, both are sealed, and
    # editing the second helper changes the object, the seal
    # and the cache key (the second module previously dropped
    # out of every one of them).
    check_tools()
    parent = tempfile.mkdtemp(prefix="build-comma-e2e-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    with open(
        os.path.join(root, "counter.mojo"), "w", encoding="utf-8"
    ) as handle:
        handle.write(_SNAPSHOT_COMMA_COUNTER)
    with open(
        os.path.join(root, "pred_a.mojo"), "w", encoding="utf-8"
    ) as handle:
        handle.write(_SNAPSHOT_COMMA_PREDICATE % (1, 1))
    pred_b_path = os.path.join(root, "pred_b.mojo")
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(
            MANIFEST_TEMPLATE.format(
                project="comma-proj", artifact="comma_obj",
                source="counter.mojo", entry="xdp_entry",
                maps="",
            )
        )

    def _build_with_mask(mask, out_name):
        with open(pred_b_path, "w", encoding="utf-8") as handle:
            handle.write(_SNAPSHOT_COMMA_PREDICATE % (mask, mask))
        out_dir = os.path.join(root, out_name)
        result = build(manifest_path, out_dir)
        assert result.success is True, result.diagnostics
        with open(
            os.path.join(out_dir, "comma_obj.evidence.json"),
            encoding="utf-8",
        ) as handle:
            doc = json.load(handle)
        return doc, sha256_file(
            os.path.join(out_dir, "comma_obj.bpf.o")
        )

    doc1, obj1 = _build_with_mask(2, "out1")
    doc2, obj2 = _build_with_mask(4, "out2")
    assert obj1 != obj2, (obj1, obj2)
    for doc in (doc1, doc2):
        assert sorted(
            entry["path"] for entry in doc["inputs"]["imports"]
        ) == ["pred_a.mojo", "pred_b.mojo"], (
            doc["inputs"]["imports"]
        )
    assert _evidence_cache_key(doc1) != _evidence_cache_key(doc2)
    frontend = [
        record for record in build(
            manifest_path, os.path.join(root, "out3")
        ).commands if record.stage == "build.frontend"
    ]
    assert len(frontend) == 1
    assert frontend[0].argv[-1] == os.path.join(
        root, "counter.mojo"
    ), frontend[0].argv
    for token in frontend[0].argv:
        assert "mojobpf-inputs-" not in token, frontend[0].argv


def test_snapshot_import_grant_end_to_end():
    # End to end: an imported GPL helper under the qualified
    # Apache pair is refused with MBPF702 before any tool runs.
    # No new grant is invented: the helper names an old GPL
    # identifier and the pair is untouched.
    check_tools()
    parent = tempfile.mkdtemp(prefix="build-gple2e-")
    root = os.path.join(parent, "proj")
    os.makedirs(root)
    with open(
        os.path.join(root, "counter.mojo"), "w", encoding="utf-8"
    ) as handle:
        handle.write(
            "# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception\n"
            "from helper import marker\n"
            "\n"
            "\n"
            "@export\n"
            "def xdp_entry(ctx: MutPointer[UInt8, MutAnyOrigin]) "
            'abi("C") -> Int32:\n'
            "    return Int32(2)\n"
        )
    with open(
        os.path.join(root, "helper.mojo"), "w", encoding="utf-8"
    ) as handle:
        handle.write(
            "# SPDX-License-Identifier: GPL-2.0-only\n"
            "def marker() -> Int32:\n"
            "    return Int32(41)\n"
        )
    manifest_path = os.path.join(root, "mojobpf.toml")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(
            MANIFEST_TEMPLATE.format(
                project="gpl-proj", artifact="gpl_obj",
                source="counter.mojo", entry="xdp_entry",
                maps="",
            )
        )
    out_dir = os.path.join(root, "out")
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    assert [item.code for item in result.diagnostics] == ["MBPF702"]
    assert result.diagnostics[0].stage == "inspect.license"
    assert result.commands == ()


def test_snapshot_two_roots_end_to_end():
    # The same genuine project built in two roots produces
    # identical evidence bytes and identical objects.
    check_tools()
    blobs = []
    objects = []
    for tag in ("root-a", "root-b"):
        parent = tempfile.mkdtemp(prefix="build-tworoots-")
        root = os.path.join(parent, tag)
        os.makedirs(root)
        filename = os.path.basename(CLASSIFIER_SOURCE)
        shutil.copyfile(
            CLASSIFIER_SOURCE, os.path.join(root, filename)
        )
        manifest_path = os.path.join(root, "mojobpf.toml")
        with open(manifest_path, "w", encoding="utf-8") as handle:
            handle.write(
                MANIFEST_TEMPLATE.format(
                    project="tworoots-proj", artifact="tworoots_obj",
                    source=filename, entry="xdp_entry",
                    maps="",
                )
            )
        out_dir = os.path.join(root, "out")
        result = build(manifest_path, out_dir)
        assert result.success is True, result.diagnostics
        with open(
            os.path.join(out_dir, "tworoots_obj.evidence.json"),
            "rb",
        ) as handle:
            raw = handle.read()
        assert parent.encode() not in raw
        blobs.append(raw)
        objects.append(sha256_file(
            os.path.join(out_dir, "tworoots_obj.bpf.o")
        ))
    assert blobs[0] == blobs[1]
    assert objects[0] == objects[1]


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
    print("build pipeline: both pinned objects reproduced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
