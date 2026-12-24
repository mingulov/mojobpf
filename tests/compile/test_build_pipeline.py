# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Pipeline tests: the reusable build interface reproduces the pins.

Builds the two canonical programs (the packet classifier and the map
round trip) through ``build_project`` and through the ``mojobpf build``
CLI, and asserts every intermediate hash matches the pinned genuine
pipeline outputs: raw frontend IR, adapted IR (via the versioned
adapter service), and the final object. An SDK-importing classifier
with no maps declared builds end to end as well, proving the
scan-gated ``-I``. The combined packet workload builds end to end
with a two-entry manifest; its byte-sum mutant is refused by the
spill gate, and entry-count mismatches in either direction fail map
reconciliation. A final test feeds invalid source through the
same interface and asserts the frontend failure is reported with
its stage and exit, leaving no object behind.

Requires the working Mojo compiler and LLVM ``llc`` on PATH (for
example the project pixi environment plus system LLVM). A missing tool
is reported as an environment failure; a hash mismatch or a build
failure is a proof failure. Neither ever passes.

Runnable directly (``python3 tests/compile/test_build_pipeline.py``)
or under any ``test_``-style runner. Standard library only.
"""

import glob
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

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

import audit  # noqa: E402
import mojobpf.build as build_module  # noqa: E402
from mojobpf.build import (  # noqa: E402
    BuildRequest,
    LOWERED_CALLEE_MARKERS,
    QUALIFIED_COMBINED_ADD_IMMS,
    QUALIFIED_CORE_ADD_IMMS,
    QUALIFIED_EVENT_ADD_IMMS,
    QUALIFIED_MAP_ADD_IMMS,
    QUALIFIED_PARSED_COMBINED2_ADD_IMMS,
    QUALIFIED_PARSED_EVENT4_ADD_IMMS,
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
UPROBE_REG_ATTEMPT = os.path.join(
    REPO_ROOT, "tests", "compile", "uprobe_reg_attempt.mojo"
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

# Pinned SHA-256 of the genuine pipeline outputs (see
# tests/probes/run_feasibility.py): the reusable interface must
# reproduce them byte-identically.
# Post-T4a-1 the classifier's adapted_ir pin tracks the parsed
# route's text (a stability pin): parsed IR differs from Lane-A
# textually (value names, global order) while compiling to the
# identical object. The object pin stays on Lane-A bytes and is
# the equivalence proof.
# Post-T4a-2 the map pins track the parsed route's bytes (both
# are stability pins): parsed map objects differ from Lane-A
# (transparent allocas instead of opaque fixed-slot asm, modern
# typed map BTF instead of legacy sized BTF), so byte identity
# cannot hold. Equivalence is proven one level down instead:
# the spill-gate add-immediate multisets match Lane-A exactly
# (dually pinned where the backend folds repeated key-address
# arithmetic), the BTF map attributes resolve to the same
# kind/key/value/entries, and the kernel suites observe
# identical verdicts on both objects.
EXPECTED_PINS = {
    "classifier": {
        "raw_ir":
            "aea81a0f56b2ecbaecd3b84c04cc3c3c373c7759ccacdcb30380ab2d2b32a39a",
        "adapted_ir":
            "e10fc29de0248cb9dbe6e4e5a89691942d53542bcefa65a96630c6f37f2882e6",
        "object":
            "17570ee79a16b64ccc4f723d00d26ae316a286cffdd3382ba3a6e6b4be95097c",
    },
    "map": {
        "raw_ir":
            "699d4a9797fc4f318064adb7f93e33df5c11e52c316d20c59c005b436241ab49",
        "adapted_ir":
            "d821e4a2d7d0d0686c7a2b9d58f28d41494af70a1b085ea301ca65d12e20d94d",
        "object":
            "741a97051533b2ab303593c3ea1422c72a5a89addc5228d2b71b8b6a5fda3652",
    },
    "tracepoint": {
        # Post-flip the adapted_ir/object pins track parsed
        # bytes (stability pins); Lane-A equivalence lives one
        # level down (the shared spill multiset, BTF kind and
        # count, kernel suites). raw_ir is frontend output and
        # route-independent.
        "raw_ir":
            "0a7cbc6a1bae8aaf2c14792e1659700b3102040d1ed81c6f941c1adeeddfe9c7",
        "adapted_ir":
            "66c6fb774c1dd986b740e18b3f2d0c4c5c1532471210bd017fcfb54de808caa7",
        "object":
            "9742927fffe8e5445b6f4c6429b34233c63632bbc0bd8aae6e015212827c9aae",
    },
    "event": {
        # Post-flip pins track parsed bytes (stability pins);
        # Lane-A equivalence lives one level down (the parsed
        # spill row, BTF pair attributes, kernel suites).
        "raw_ir":
            "1839440caeb6fd6b680aeeffc3e83b8c5843928bd370949c36522e080df2c69b",
        "adapted_ir":
            "4d69feac22132e94e3a9fdf87682e346668a566edb990083d50f0f0018a4ee08",
        "object":
            "61ff0825a6e284e7bb88d35e1cef80adb5be580bf8bc15a8db6fb65ce94c7cbf",
    },
    "event_small": {
        # The small-ring twin: same vector, 4096-byte
        # companion, same parsed spill multiset.
        "raw_ir":
            "3ceb19693fb0674655a443867396118d464752e66e94176a00047a34234f4f3c",
        "adapted_ir":
            "84d3074c2dca0f192adee8ad358d6f8ba292c3031ac146f6af9fc5b8a30317c9",
        "object":
            "8f61138c79080273908ee0edfcb1d259183b9b66fe1097cd7f70f20d935055d7",
    },
    "uprobe": {
        # Post-flip the adapted_ir/object pins track parsed
        # bytes (stability pins); Lane-A equivalence lives one
        # level down (the shared spill multiset, BTF kind and
        # count, kernel suites). raw_ir is frontend output and
        # route-independent.
        "raw_ir":
            "e95d4c1279e63227db1ce4eca7e10735d5a5b8b3fb2eb4f1cf9445617fc21ba2",
        "adapted_ir":
            "07e9e65459e2b7e1ee65f88f329bbf1395d06a97720684036c1953640417ad83",
        "object":
            "5f47bb59fd7edda93d34b201283a1b13d8712d0e749ea8cfda5a689306642daa",
    },
    "reserve": {
        # Post-flip the object pin tracks parsed bytes (a
        # stability pin); Lane-A equivalence lives one level
        # down (the parsed spill row, BTF kind and count,
        # kernel suites).
        "object":
            "7dbf51ad59555ec7016cb121dbfdd4b5a15f352b0f17b3271f0d6022b68b1a50",
    },
    "core": {
        # Post-flip the pins track parsed bytes (stability
        # pins); Lane-A equivalence lives one level down
        # (the shared spill multiset, BTF map attributes and
        # value size, the relocation pair at either reviewed
        # layout, kernel suites). raw_ir is frontend output
        # and route-independent.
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
        # Post-flip the adapted_ir/object pins track parsed
        # bytes (stability pins); Lane-A equivalence lives one
        # level down (the shared spill row, kernel suites).
        # raw_ir is frontend output and route-independent.
        "raw_ir":
            "daac962acc76c45f62dad247458511f66b41258b556f18352917648041e3a7f3",
        "adapted_ir":
            "f5855d593699d4cd64334fa187912b29344caaf2efd4f816f9a790497246b56b",
        "object":
            "91280a3185383fe983e22dbe113b40cb31e5b55436f7a67209539b7f1be9ee1c",
    },
    "skb_store": {
        # Post-flip the adapted_ir/object pins track parsed
        # bytes (stability pins); Lane-A equivalence lives one
        # level down (the shared spill row, kernel suites).
        "raw_ir":
            "bd21502f8072979fd19bd365d08bb0b30fd0c5e7b1261158735d174955460f55",
        "adapted_ir":
            "481f05624c693e2f4e704089029d569f898cc8c5db71eca6ebcd5be5d1897299",
        "object":
            "dcaf80fb7fc78252b64f37bcac28949778f125b27e67aa8cae3d895e62d84db7",
    },
    "skb_loadmap": {
        # Post-flip the adapted_ir/object pins track parsed
        # bytes (stability pins); Lane-A equivalence lives one
        # level down (the shared spill row, BTF map facts,
        # kernel suites).
        "raw_ir":
            "e9fe21a52a10c000936592f775cc9363bb53b6f01e690459636b3633035ba951",
        "adapted_ir":
            "59b49811ff9b9457272022ee40f73486d5602a2853c14bd771dda6e442b76540",
        "object":
            "356107bcfe5ef9e4f721cdbdaec06bb0097b095f4031b4e8525975d4f7f6ec39",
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
HASH_MIXED_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "maps_hash_mixed.mojo"
)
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
LRU_MIXED_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "maps_lru_mixed.mojo"
)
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
OOB_KEY_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "maps_oob_key.mojo"
)
MIXED_KIND_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "maps_mixed_kind.mojo"
)
RMW5_SOURCE = os.path.join(
    REPO_ROOT, "tests", "compile", "maps_rmw5_attempt.mojo"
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
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_parsed_map_roundtrip_builds():
    # T4a-2 Step 5: array map migrates. The parsed object
    # publishes through the spill gate (its key/value cells are
    # the lowering's allocas, not fixed slots) with the same
    # qualified add-immediate multiset as Lane-A.
    check_tools()
    manifest_path, out_dir = write_project(
        MAP_SOURCE, "xdp_entry", "roundtrip_obj", True
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        with open(
            os.path.join(out_dir, "roundtrip_obj.evidence.json"),
            encoding="utf-8",
        ) as handle:
            evidence = json.load(handle)
        assert "ir-adapter(parsed)" in evidence["transforms"], (
            evidence["transforms"]
        )
        objects = sorted(glob.glob(os.path.join(out_dir, "*.o")))
        assert len(objects) == 1, objects
        with open(objects[0], "rb") as handle:
            image = handle.read()
        assert build_module._section_add_immediates(
            image, b"xdp",
        ) == sorted(QUALIFIED_MAP_ADD_IMMS)
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_parsed_map_unchecked_publishes_with_warning():
    # T4a-2 kernel-negative parity: the unchecked shape publishes
    # through the parsed route exactly as through Lane-A (the
    # straight-line codegen folds one key-address computation, so
    # the spill gate admits its pinned multiset), carrying one
    # MBPF220 warning for the unproved null check. The kernel
    # verifier remains the decider per release (R1-T2 gates).
    check_tools()
    manifest_path, out_dir = write_project(
        UNCHECKED_SOURCE, "xdp_entry", "unchecked_obj", True
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        codes = [item.code for item in result.diagnostics]
        assert codes == ["MBPF220"], result.diagnostics
        warning = result.diagnostics[0]
        assert warning.severity == "warning", warning
        assert warning.stage == "adapter.transform", warning
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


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


def test_map_object_beyond_qualified_shape_rejected():
    # The plus-two mutation is audit-clean map IR whose object
    # carries [-16, -4, -4, 2]: the spill gate must refuse to
    # publish it with MBPF107 after a successful backend step.
    check_tools()
    if not os.path.isfile(MUTATED_SOURCE):
        raise EnvironmentFailure("missing repo file: %s" % MUTATED_SOURCE)
    manifest_path, out_dir = write_project(
        MUTATED_SOURCE, "xdp_entry", "mutated_obj", True
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert_failure(result, out_dir)
        diagnostic = result.diagnostics[0]
        assert diagnostic.code == "MBPF107", diagnostic
        assert diagnostic.stage == "build.backend", diagnostic
        assert "[-16, -4, -4, 2]" in diagnostic.explanation, diagnostic
        assert "[-16, -4, -4, 1]" in diagnostic.explanation, diagnostic
        backend = [
            record for record in result.commands
            if record.stage == "build.backend"
        ]
        assert len(backend) == 2
        assert all(record.status == "ok" for record in backend), backend
        assert result.work_dir is not None
        with open(
            os.path.join(result.work_dir, "xdp_entry.raw.ll"),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "map"
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_five_pair_program_refused_at_build_time():
    # Five read-modify-write pairs over dense keys 0..4 are
    # audit-clean (the N-pair rule is unbounded) and adapt to a
    # five-entry map, but no manifest can declare 5 entries and
    # the ("map", 5) shape has no qualified multiset: the spill
    # gate must refuse to publish it with MBPF107 after a
    # successful backend step, before the MIR conjunct runs.
    check_tools()
    if not os.path.isfile(RMW5_SOURCE):
        raise EnvironmentFailure("missing repo file: %s" % RMW5_SOURCE)
    manifest_path, out_dir = write_project(
        RMW5_SOURCE, "xdp_entry", "rmw5_obj", True, max_entries=4
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert_failure(result, out_dir)
        diagnostic = result.diagnostics[0]
        assert diagnostic.code == "MBPF107", diagnostic
        assert diagnostic.stage == "build.backend", diagnostic
        assert "map shape over 5 entries" in diagnostic.explanation, (
            diagnostic
        )
        assert "no qualified add-immediate" in diagnostic.explanation, (
            diagnostic
        )
        backend = [
            record for record in result.commands
            if record.stage == "build.backend"
        ]
        assert len(backend) == 1
        assert all(record.status == "ok" for record in backend), backend
        assert result.work_dir is not None
        with open(
            os.path.join(result.work_dir, "xdp_entry.raw.ll"),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "map"
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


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


def test_combined_builds_through_driver():
    # The array combined workload builds end to end through
    # the parsed route with a two-entry manifest: audit,
    # adapter, spill gate, inspection, and entry-count
    # reconciliation all pass and the object is published with
    # the parsed folded-key multiset.
    check_tools()
    manifest_path, out_dir = write_project(
        COMBINED_SOURCE, "xdp_entry", "combined_obj", True,
        max_entries=2,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert [item.role for item in result.artifacts] == [
            "object", "evidence",
        ]
        assert result.work_dir is not None
        with open(
            os.path.join(result.work_dir, "xdp_entry.raw.ll"),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "combined"
        with open(
            os.path.join(out_dir, "combined_obj.evidence.json"),
            encoding="utf-8",
        ) as handle:
            evidence = json.load(handle)
        assert "ir-adapter(parsed)" in evidence["transforms"], (
            evidence["transforms"]
        )
        object_path = os.path.join(out_dir, "combined_obj.bpf.o")
        assert os.path.isfile(object_path)
        with open(object_path, "rb") as handle:
            image = handle.read()
        assert build_module._section_add_immediates(
            image, b"xdp",
        ) == sorted(QUALIFIED_PARSED_COMBINED2_ADD_IMMS)
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_parsed_percpu_combined_builds():
    # The per-CPU combined workload builds end to end through
    # the parsed route with a two-entry per-CPU manifest and
    # publishes the same folded-key multiset as its array twin
    # (the kind selects helpers and BTF, not stack arithmetic).
    check_tools()
    manifest_path, out_dir = write_project(
        PERCPU_COMBINED_SOURCE, "xdp_entry", "pcpu_comb_parsed_obj",
        True, max_entries=2, map_type="percpu_array",
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        with open(
            os.path.join(
                out_dir, "pcpu_comb_parsed_obj.evidence.json"),
            encoding="utf-8",
        ) as handle:
            evidence = json.load(handle)
        assert "ir-adapter(parsed)" in evidence["transforms"], (
            evidence["transforms"]
        )
        object_path = os.path.join(
            out_dir, "pcpu_comb_parsed_obj.bpf.o")
        assert os.path.isfile(object_path)
        with open(object_path, "rb") as handle:
            image = handle.read()
        assert build_module._section_add_immediates(
            image, b"xdp",
        ) == sorted(QUALIFIED_PARSED_COMBINED2_ADD_IMMS)
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_combined_object_beyond_qualified_shape_rejected():
    # The byte-sum mutation is audit-clean combined IR whose
    # parsed object carries [-16, -16, -4, -4, -4, 1, 1, 15]:
    # the spill gate must refuse to publish it with MBPF107
    # after a successful backend step. Post-combined-flip the
    # gate sees parsed bytes (one folded key slot) and names
    # both multisets; the mutation's extra increment matches
    # neither.
    check_tools()
    manifest_path, out_dir = write_project(
        COMBINED_MUTATED_SOURCE, "xdp_entry", "combined_mut_obj",
        True, max_entries=2,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert_failure(result, out_dir)
        diagnostic = result.diagnostics[0]
        assert diagnostic.code == "MBPF107", diagnostic
        assert diagnostic.stage == "build.backend", diagnostic
        assert "combined object" in diagnostic.explanation, diagnostic
        assert "[-16, -16, -4, -4, -4, 1, 1, 15]" in (
            diagnostic.explanation
        ), diagnostic
        assert "[-16, -16, -4, -4, -4, -4, 1, 15] (lane-a)" in (
            diagnostic.explanation
        ), diagnostic
        assert "[-16, -16, -4, -4, -4, 1, 15] (parsed)" in (
            diagnostic.explanation
        ), diagnostic
        backend = [
            record for record in result.commands
            if record.stage == "build.backend"
        ]
        assert len(backend) == 2
        assert all(record.status == "ok" for record in backend), backend
        assert result.work_dir is not None
        with open(
            os.path.join(result.work_dir, "xdp_entry.raw.ll"),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "combined"
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_combined_entries_mismatch_rejected():
    # A combined program paired with a one-entry manifest passes
    # the audit, adapter, backend, and spill gate, then fails map
    # reconciliation with MBPF216: the emitted two-entry map
    # disagrees with the declared count. Nothing is published.
    check_tools()
    manifest_path, out_dir = write_project(
        COMBINED_SOURCE, "xdp_entry", "combined_mismatch_obj", True,
        max_entries=1,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert_failure(result, out_dir)
        diagnostic = result.diagnostics[0]
        assert diagnostic.code == "MBPF216", diagnostic
        assert diagnostic.stage == "build.backend", diagnostic
        assert "2-entry map" in diagnostic.explanation, diagnostic
        assert "max_entries = 1" in diagnostic.explanation, diagnostic
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_map_entries_mismatch_rejected():
    # The mirror case: a one-entry map program paired with a
    # two-entry manifest fails the same reconciliation with
    # MBPF216 instead of publishing a miscounted artifact.
    check_tools()
    manifest_path, out_dir = write_project(
        MAP_SOURCE, "xdp_entry", "map_mismatch_obj", True,
        max_entries=2,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF216", diagnostic
    assert diagnostic.stage == "build.backend", diagnostic
    assert "1-entry map" in diagnostic.explanation, diagnostic
    assert "max_entries = 2" in diagnostic.explanation, diagnostic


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


def test_map_kind_mismatch_rejected():
    # A per-CPU pair program paired with an array manifest never
    # builds. Post-percpu-flip the mismatch refuses in the
    # contract comparison (MBPF219) instead of reaching backend
    # kind reconciliation (MBPF216 keeps guarding the gate
    # itself: mixed-kind Lane-A traffic still reaches it).
    check_tools()
    manifest_path, out_dir = write_project(
        PERCPU_RMW_SOURCES[4], "xdp_entry", "kind_mismatch_obj", True,
        max_entries=4, map_type="array",
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF219", diagnostic
    assert diagnostic.stage == "adapter.transform", diagnostic
    assert "declares array" in diagnostic.explanation, diagnostic
    assert "scans as percpu" in diagnostic.explanation, diagnostic


def test_verify_gate_parsed_object_kind_mismatch_rejected():
    # The parsed kind arm binds manifest to object: an array
    # manifest cross-wired with a hash-built object fails
    # closed with MBPF216 (the spec contract already bound
    # manifest to IR at authoring, so only a lying object
    # reaches this comparison). The gate runs directly because
    # honest builds never produce the cross-wiring.
    check_tools()
    manifest_path, out_dir = write_project(
        MAP_SOURCE, "xdp_entry", "crosswire_array_obj", True,
        max_entries=1,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert result.work_dir is not None
        adapted = os.path.join(
            result.work_dir, "xdp_entry.adapter", "adapted.ll"
        )
        assert os.path.isfile(adapted), adapted
        manifest = parse_manifest(manifest_path)
        program = manifest.programs[0]
        hash_manifest_path, hash_out = write_project(
            HASH_RMW_SOURCES[1], "xdp_entry", "crosswire_hash_obj",
            True, max_entries=1, map_type="hash",
            template=HASH_MANIFEST_TEMPLATE,
        )
        hash_result = build(hash_manifest_path, hash_out, save_temps=True)
        try:
            assert hash_result.success is True, hash_result.diagnostics
            assert hash_result.work_dir is not None
            staged = os.path.join(
                hash_result.work_dir, "xdp_entry.bpf.o"
            )
            assert os.path.isfile(staged), staged
            outcome = _verify_gate_outcome(
                manifest, program, staged, adapted, "parsed",
            )
            assert [item.code for item in outcome] == ["MBPF216"], outcome
            assert outcome[0].stage == "build.backend", outcome
            assert "emits a hash map" in outcome[0].explanation, outcome
            assert "map_type = 'array'" in outcome[0].explanation, outcome
        finally:
            if hash_result.work_dir is not None:
                shutil.rmtree(hash_result.work_dir, ignore_errors=True)
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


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


def test_hash_kind_mismatch_rejected():
    # A hash pair program paired with an array manifest never
    # builds. Post-hash-flip both kinds are flipped, so the
    # mismatch refuses in the contract comparison (MBPF219)
    # instead of reaching backend kind reconciliation (MBPF216
    # keeps guarding the gate itself: the LRU Lane-A mismatch
    # still reaches it).
    check_tools()
    manifest_path, out_dir = write_project(
        HASH_RMW_SOURCES[4], "xdp_entry", "hash_kind_mismatch_obj",
        True, max_entries=4, map_type="array",
        template=HASH_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF219", diagnostic
    assert diagnostic.stage == "adapter.transform", diagnostic
    assert "declares array" in diagnostic.explanation, diagnostic
    assert "scans as hash" in diagnostic.explanation, diagnostic


def test_array_program_hash_manifest_rejected():
    # An array pair program paired with a hash manifest never
    # builds. Post-hash-flip both kinds are flipped, so the
    # mismatch refuses in the contract comparison (MBPF219)
    # instead of the unflipped-kind arm (a mismatch is a
    # contract refusal, never a silent cross-kind lowering).
    check_tools()
    manifest_path, out_dir = write_project(
        RMW_SOURCES[4], "xdp_entry", "array_hash_mismatch_obj", True,
        max_entries=4, map_type="hash",
        template=HASH_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF219", diagnostic
    assert diagnostic.stage == "adapter.transform", diagnostic
    assert "declares hash" in diagnostic.explanation, diagnostic
    assert "scans as array" in diagnostic.explanation, diagnostic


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


def test_lru_kind_mismatch_rejected():
    # An LRU pair program paired with an array manifest never
    # builds. Post-LRU-flip the mismatch refuses in the
    # contract comparison (MBPF219) instead of reaching backend
    # kind reconciliation (MBPF216 keeps guarding the gate
    # itself: the percpu Lane-A mismatch still reaches it).
    check_tools()
    manifest_path, out_dir = write_project(
        LRU_RMW_SOURCES[4], "xdp_entry", "lru_kind_mismatch_obj",
        True, max_entries=4, map_type="array",
        template=LRU_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF219", diagnostic
    assert diagnostic.stage == "adapter.transform", diagnostic
    assert "declares array" in diagnostic.explanation, diagnostic
    assert "scans as lru" in diagnostic.explanation, diagnostic


def test_array_program_lru_manifest_rejected():
    # An array pair program paired with an LRU manifest never
    # builds. Post-LRU-flip both sides are flipped, so the
    # mismatch refuses in the contract comparison (MBPF219)
    # instead of the unflipped-kind arm.
    check_tools()
    manifest_path, out_dir = write_project(
        RMW_SOURCES[4], "xdp_entry", "array_lru_mismatch_obj", True,
        max_entries=4, map_type="lru_hash",
        template=LRU_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF219", diagnostic
    assert diagnostic.stage == "adapter.transform", diagnostic
    assert "declares lru" in diagnostic.explanation, diagnostic
    assert "scans as array" in diagnostic.explanation, diagnostic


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


def test_multientry_count_mismatch_rejected():
    # A four-pair program paired with a two-entry manifest fails
    # count reconciliation with MBPF216.
    check_tools()
    manifest_path, out_dir = write_project(
        RMW_SOURCES[4], "xdp_entry", "count_mismatch_obj", True,
        max_entries=2,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF216", diagnostic
    assert diagnostic.stage == "build.backend", diagnostic
    assert "4-entry map" in diagnostic.explanation, diagnostic
    assert "max_entries = 2" in diagnostic.explanation, diagnostic


def test_noncore_value_size_keeps_base_behavior():
    # Value-size reconciliation is core-family only: a non-core
    # object whose BTF value size disagrees with the manifest
    # passes the gate exactly as before the core slice (kind and
    # entry count only), while a core object with a disagreeing
    # value size still fails closed with MBPF216. The gate runs
    # directly because the mutation applies post-build.
    check_tools()
    manifest_path, out_dir = write_project(
        MAP_SOURCE, "xdp_entry", "noncore_value_obj", True,
        max_entries=1,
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
        assert not manifest.target.core
        program = manifest.programs[0]
        assert _verify_gate_outcome(
            manifest, program, staged, adapted, "parsed"
        ) == []
        mutated = _mutate_value_size(
            staged, result.work_dir, "noncore_mut16", 16
        )
        outcome = _verify_gate_outcome(
            manifest, manifest.programs[0], mutated, adapted,
            "parsed",
        )
        assert outcome == [], (
            "non-core value mismatch must keep base behavior: %s"
            % (outcome,)
        )
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)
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


def test_key_size_mismatch_refused():
    # Key-size reconciliation covers every family: a non-core,
    # core, or event object whose BTF key size disagrees with
    # the manifest refuses with MBPF216. The gate runs directly
    # because the mutation applies post-build.
    check_tools()
    manifest_path, out_dir = write_project(
        MAP_SOURCE, "xdp_entry", "noncore_key_obj", True,
        max_entries=1,
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert result.success is True, result.diagnostics
        assert result.work_dir is not None
        staged = os.path.join(result.work_dir, "xdp_entry.bpf.o")
        adapted = os.path.join(
            result.work_dir, "xdp_entry.adapter", "adapted.ll"
        )
        manifest = parse_manifest(manifest_path)
        assert not manifest.target.core
        program = manifest.programs[0]
        assert _verify_gate_outcome(
            manifest, program, staged, adapted, "parsed"
        ) == []
        mutated = _mutate_key_size(
            staged, result.work_dir, "noncore_key8", 8
        )
        outcome = _verify_gate_outcome(
            manifest, manifest.programs[0], mutated, adapted,
            "parsed",
        )
        assert [item.code for item in outcome] == ["MBPF216"], outcome
        assert "map key" in outcome[0].explanation, outcome[0]
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)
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
    event_manifest_path, event_out = write_event_project(
        EVENT_SOURCE, "event_key_obj"
    )
    event_result = build(
        event_manifest_path, event_out, save_temps=True
    )
    try:
        assert event_result.success is True, event_result.diagnostics
        assert event_result.work_dir is not None
        staged = os.path.join(
            event_result.work_dir, "trace_entry.bpf.o"
        )
        adapted = os.path.join(
            event_result.work_dir, "trace_entry.adapter",
            "adapted.ll",
        )
        manifest = parse_manifest(event_manifest_path)
        program = manifest.programs[0]
        assert _verify_gate_outcome(
            manifest, program, staged, adapted, "parsed"
        ) == []
        mutated = _mutate_key_size(
            staged, event_result.work_dir, "event_key8", 8
        )
        outcome = _verify_gate_outcome(
            manifest, manifest.programs[0], mutated, adapted,
            "parsed",
        )
        assert [item.code for item in outcome] == ["MBPF216"], outcome
        assert "map key" in outcome[0].explanation, outcome[0]
    finally:
        if event_result.work_dir is not None:
            shutil.rmtree(event_result.work_dir, ignore_errors=True)


def test_mismatched_entry_section_refused_through_driver():
    # A manifest program whose entry disagrees with its source
    # refuses before any artifact exists. Post-T4a-1 the parsed
    # route authors its lowering spec from the manifest contract
    # for the IR's entry, so a manifest that never declares the
    # entry refuses at spec authoring (MBPF219) instead of
    # reaching the backend section gate (MBPF216 keeps guarding
    # the gate itself; see the next test).
    check_tools()
    manifest_path, out_dir = write_project(
        CLASSIFIER_SOURCE, "trace_entry", "section_mismatch_obj",
        False, template=TRACEPOINT_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF219", diagnostic
    assert diagnostic.stage == "adapter.transform", diagnostic
    assert "xdp_entry" in diagnostic.explanation, diagnostic
    assert "declare the entry program exactly once" in (
        diagnostic.remedy or ""
    ), diagnostic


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
    # A bytes4096 declaration under a non-core program shape
    # refuses instead of publishing an 8-byte object under a
    # 4096-byte declaration. Core profiles stay on Lane-A (the
    # parsed slice proves no CO-RE program), so the value-type
    # mismatch reaches backend reconciliation (MBPF216), the
    # same code the event-shape sibling pins.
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
    assert diagnostic.code == "MBPF216", diagnostic
    assert diagnostic.stage == "build.backend", diagnostic
    assert "not the core shape" in diagnostic.explanation, diagnostic


def test_bytes4096_pair_member_outside_core_refused():
    # The same refusal for the event pair: a bytes4096 state-map
    # declaration under the event shape refuses with MBPF216.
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
    assert diagnostic.code == "MBPF216", diagnostic
    assert diagnostic.stage == "build.backend", diagnostic
    assert "mojobpf_map0" in diagnostic.explanation, diagnostic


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


def test_oob_key_rejected_through_driver():
    # A key literal outside every supported map is refused at the
    # adapter audit with MBPF307 before any object exists.
    check_tools()
    manifest_path, out_dir = write_project(
        OOB_KEY_SOURCE, "xdp_entry", "oob_key_obj", True,
        max_entries=1,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF307", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic


def test_mixed_kind_rejected_through_driver():
    # Array and per-CPU handle loads in one program match no map
    # count family: MBPF307 at the adapter audit.
    check_tools()
    manifest_path, out_dir = write_project(
        MIXED_KIND_SOURCE, "xdp_entry", "mixed_kind_obj", True,
        max_entries=1,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF307", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic


def test_hash_mixed_kind_rejected_through_driver():
    # Array and hash handle loads in one program match no map
    # count family: MBPF307 at the adapter audit.
    check_tools()
    manifest_path, out_dir = write_project(
        HASH_MIXED_SOURCE, "xdp_entry", "hash_mixed_kind_obj", True,
        max_entries=1, map_type="hash",
        template=HASH_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF307", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic


def test_lru_mixed_kind_rejected_through_driver():
    # Array and LRU handle loads in one program match no map
    # count family: MBPF307 at the adapter audit.
    check_tools()
    manifest_path, out_dir = write_project(
        LRU_MIXED_SOURCE, "xdp_entry", "lru_mixed_kind_obj", True,
        max_entries=1, map_type="lru_hash",
        template=LRU_MANIFEST_TEMPLATE,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF307", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic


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
        for key, relpath in (
            ("raw_ir", "trace_entry.raw.ll"),
            ("adapted_ir", os.path.join("trace_entry.adapter",
                                        "adapted.ll")),
        ):
            observed = sha256_file(os.path.join(workdir, relpath))
            assert observed == pins[key], (
                "%s mismatch: observed %s expected %s"
                % (key, observed, pins[key])
            )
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
        assert "ir-adapter(parsed)" in evidence["transforms"], (
            evidence["transforms"]
        )
        object_path = os.path.join(out_dir, "tracepoint_obj.bpf.o")
        with open(object_path, "rb") as handle:
            image = handle.read()
        # The parsed tracepoint object carries the same spill
        # multiset as Lane-A (the filter key is used once, so
        # nothing folds): the shared row covers both routes.
        assert build_module._section_add_immediates(
            image, build_module.TRACEPOINT_GATE_SECTION,
        ) == sorted(QUALIFIED_TRACEPOINT_ADD_IMMS)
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


def test_tracepoint_count_two_rejected():
    # The plus-two tracepoint program is audit-clean IR whose
    # object carries [-16, -4, -4, -4, 2]: the spill gate must
    # refuse to publish it with MBPF107 after a successful
    # backend step.
    check_tools()
    manifest_path, out_dir = write_tracepoint_project(
        TRACEPOINT_COUNT_TWO_SOURCE, "tracepoint_two_obj"
    )
    result = build(manifest_path, out_dir, save_temps=True)
    try:
        assert_failure(result, out_dir)
        diagnostic = result.diagnostics[0]
        assert diagnostic.code == "MBPF107", diagnostic
        assert diagnostic.stage == "build.backend", diagnostic
        assert "tracepoint object" in diagnostic.explanation, diagnostic
        assert "[-16, -4, -4, -4, 2]" in diagnostic.explanation, diagnostic
        assert "[-16, -4, -4, -4, 1]" in diagnostic.explanation, diagnostic
        backend = [
            record for record in result.commands
            if record.stage == "build.backend"
        ]
        assert len(backend) == 2
        assert all(record.status == "ok" for record in backend), backend
        assert result.work_dir is not None
        with open(
            os.path.join(result.work_dir, "trace_entry.raw.ll"),
            "r", encoding="utf-8",
        ) as handle:
            assert audit.validate(handle.read()) == "tracepoint"
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_tracepoint_entries_mismatch_rejected():
    # A tracepoint program paired with a one-entry manifest passes
    # the audit, adapter, backend, and spill gate, then fails map
    # reconciliation with MBPF216: the emitted two-entry map
    # disagrees with the declared count. Nothing is published.
    check_tools()
    manifest_path, out_dir = write_tracepoint_project(
        TRACEPOINT_SOURCE, "tracepoint_mismatch_obj", max_entries=1
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF216", diagnostic
    assert diagnostic.stage == "build.backend", diagnostic
    assert "2-entry map" in diagnostic.explanation, diagnostic
    assert "max_entries = 1" in diagnostic.explanation, diagnostic


def test_tracepoint_ctx_attempt_rejected_through_driver():
    # The context-reading tracepoint program matches the count
    # vector but uses its entry parameter: MBPF317 at the adapter
    # audit before any object exists.
    check_tools()
    manifest_path, out_dir = write_tracepoint_project(
        TRACEPOINT_CTX_SOURCE, "tracepoint_ctx_obj"
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF317", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic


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
        for key, relpath in (
            ("raw_ir", "trace_entry.raw.ll"),
            ("adapted_ir", os.path.join("trace_entry.adapter",
                                        "adapted.ll")),
        ):
            observed = sha256_file(os.path.join(workdir, relpath))
            assert observed == pins[key], (
                "%s mismatch: observed %s expected %s"
                % (key, observed, pins[key])
            )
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
        assert "ir-adapter(parsed)" in evidence["transforms"], (
            evidence["transforms"]
        )
        object_path = os.path.join(out_dir, "event_obj.bpf.o")
        with open(object_path, "rb") as handle:
            image = handle.read()
        # The parsed event object carries its own spill row
        # (the record cell base plus folded key/value
        # addressing), not the Lane-A view multiset.
        assert build_module._section_add_immediates(
            image, build_module.TRACEPOINT_GATE_SECTION,
        ) == sorted(QUALIFIED_PARSED_EVENT4_ADD_IMMS)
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
        for key, relpath in (
            ("raw_ir", "trace_entry.raw.ll"),
            ("adapted_ir", os.path.join("trace_entry.adapter",
                                        "adapted.ll")),
        ):
            observed = sha256_file(os.path.join(workdir, relpath))
            assert observed == pins[key], (
                "%s mismatch: observed %s expected %s"
                % (key, observed, pins[key])
            )
        object_path = os.path.join(
            out_dir, "event_small_obj.bpf.o"
        )
        with open(object_path, "rb") as handle:
            image = handle.read()
        assert build_module._section_add_immediates(
            image, build_module.TRACEPOINT_GATE_SECTION,
        ) == sorted(QUALIFIED_PARSED_EVENT4_ADD_IMMS)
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


def test_event_entries_mismatch_rejected():
    # An event program paired with a two-entry manifest passes
    # the audit, adapter, backend, and spill gate, then fails
    # map reconciliation with MBPF216: the emitted four-entry
    # map disagrees with the declared count. Nothing is
    # published.
    check_tools()
    manifest_path, out_dir = write_event_project(
        EVENT_SOURCE, "event_mismatch_obj", max_entries=2
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF216", diagnostic
    assert diagnostic.stage == "build.backend", diagnostic


def test_event_ring_size_mismatch_rejected():
    # An event program paired with a manifest naming the other
    # ring size refuses at spec authoring with MBPF219: the
    # emitted companion must serve the audited size tag.
    # Nothing compiles.
    check_tools()
    manifest_path, out_dir = write_event_project(
        EVENT_SOURCE, "event_ring_obj", ring_size=4096
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF219", diagnostic
    assert "ring-buffer size" in diagnostic.explanation, diagnostic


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
    # The decision program under the base profile fails before
    # any object is published. Post-T4a-1 the parsed lowering
    # owns the profile/shape check (the subprogram slice needs
    # the subprog profile), so the refusal arrives at the
    # adapter (MBPF219) instead of the pre-publication
    # inspection gate (MBPF406/MBPF407).
    check_tools()
    manifest_path, out_dir = write_project(
        SUBPROG_SOURCE, "xdp_entry", "subprog_base_obj", False,
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    codes = [item.code for item in result.diagnostics]
    assert codes == ["MBPF219"], result.diagnostics
    diagnostic = result.diagnostics[0]
    assert diagnostic.stage == "adapter.transform", diagnostic
    assert "parsed lowering refused" in diagnostic.explanation, diagnostic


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
        for key, relpath in (
            ("raw_ir", "uprobe_entry.raw.ll"),
            ("adapted_ir", os.path.join("uprobe_entry.adapter",
                                        "adapted.ll")),
        ):
            observed = sha256_file(os.path.join(workdir, relpath))
            assert observed == pins[key], (
                "%s mismatch: observed %s expected %s"
                % (key, observed, pins[key])
            )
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


def test_uprobe_reg_attempt_refused_through_driver():
    # The non-pinned register attempt is refused at the adapter
    # audit with MBPF317 before any object exists, carrying the
    # offending source line.
    check_tools()
    manifest_path, out_dir = write_uprobe_project(
        UPROBE_REG_ATTEMPT, "uprobe_reg_obj"
    )
    result = build(manifest_path, out_dir)
    assert_failure(result, out_dir)
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "MBPF317", diagnostic
    assert diagnostic.stage == "adapter.audit", diagnostic
    assert diagnostic.location is not None, diagnostic
    assert "uprobe_reg_attempt.mojo" in diagnostic.location, (
        diagnostic
    )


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


def _check_skb_pins(entry, pins_key, artifact, spills):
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
        for key, relpath in (
            ("raw_ir", "%s.raw.ll" % entry),
            ("adapted_ir", os.path.join("%s.adapter" % entry,
                                        "adapted.ll")),
        ):
            observed = sha256_file(os.path.join(workdir, relpath))
            assert observed == pins[key], (
                "%s mismatch: observed %s expected %s"
                % (key, observed, pins[key])
            )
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
        assert "ir-adapter(parsed)" in evidence["transforms"], (
            evidence["transforms"]
        )
        object_path = os.path.join(
            out_dir, "%s.bpf.o" % artifact)
        with open(object_path, "rb") as handle:
            image = handle.read()
        # The parsed skb objects carry the same spill
        # multisets as Lane-A: the shared rows cover both
        # routes.
        section = build_module.ENTRY_PROGRAM_SECTIONS[entry][1]
        assert build_module._section_add_immediates(
            image, section.encode("ascii"),
        ) == sorted(spills)
    finally:
        if result.work_dir is not None:
            shutil.rmtree(result.work_dir, ignore_errors=True)


def test_skb_socket_matches_pins():
    check_tools()
    _check_skb_pins(
        "socket_entry", "skb_socket", "socket_obj",
        QUALIFIED_SKB_ADD_IMMS,
    )


def test_skb_store_matches_pins():
    check_tools()
    _check_skb_pins(
        "tc_entry", "skb_store", "store_obj",
        QUALIFIED_SKB_ADD_IMMS,
    )


def test_skb_loadmap_matches_pins():
    check_tools()
    _check_skb_pins(
        "tc_entry", "skb_loadmap", "loadmap_obj",
        QUALIFIED_SKB_LOADMAP_ADD_IMMS,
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
