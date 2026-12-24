# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Version and location of the packaged ``mojobpf`` Mojo package.

The Mojo sources under ``resources/sdk/mojobpf/`` define what consumer
programs may import; their names and signatures are pinned by the
project's surface tests.

Versioning: ``SDK_VERSION`` is ``"<major>.<minor>"``. Within one
major version only additive changes are allowed (new modules or new
names with new signatures); removing or renaming a module or name,
or changing a pinned signature, requires a major-version bump. The
build stamps ``SDK_VERSION`` into provenance and evidence, and the
cache key covers it, so objects built under different SDK versions
never share a cache entry.

Leading-underscore modules and names are reserved as internals and
are never exported.

Standard library only.
"""

from __future__ import annotations

import os

SDK_SCHEMA_VERSION = 1
# Minor 1 adds the events module (fixed-record ring-buffer
# vocabulary). No 1.0 name or signature changed: the frozen 1.0
# surface is a strict subset of this one, and the compatibility
# suite checks that against its frozen 1.0 baseline.
# Minor 2 adds the core module (the two pinned CO-RE field
# operations). No 1.0 or 1.1 name or signature changed.
# Minor 3 adds the hash map handle (`HashHandle`) and its kind
# constant (`MAP_TYPE_HASH`) to the maps module. No 1.0, 1.1, or
# 1.2 name or signature changed.
# Minor 4 adds the explicit ring-reservation vocabulary
# (`ReserveResult`, `bpf_ringbuf_reserve`, `bpf_ringbuf_submit`,
# `bpf_ringbuf_discard`, and the three helper-ID constants) to
# the events module. No 1.0, 1.1, 1.2, or 1.3 name or signature
# changed.
# Minor 5 adds the uprobe module (the pinned x86-64
# first-argument register read `uprobe_first_arg` plus its word
# and byte constants). No 1.0, 1.1, 1.2, 1.3, or 1.4 name or
# signature changed.
# Minor 6 adds the LRU hash map handle (`LruHandle`) and its kind
# constant (`MAP_TYPE_LRU_HASH`) to the maps module. No 1.0, 1.1,
# 1.2, 1.3, 1.4, or 1.5 name or signature changed.
# Minor 7 adds the skb helpers (`bpf_skb_load_bytes`,
# `bpf_skb_store_bytes`, and the two helper-ID constants) to the
# helpers module. No 1.0, 1.1, 1.2, 1.3, 1.4, 1.5, or 1.6 name or
# signature changed.
# Minor 8 adds the per-CPU hash map handle (`PercpuHashHandle`)
# and its kind constant (`MAP_TYPE_PERCPU_HASH`) to the maps
# module. No 1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, or 1.7 name or
# signature changed.
# Minor 9 adds maps declared in the source to the maps module:
# `Map`, its lookup result `MapValue`, and the names `ArrayMap`,
# `PercpuArrayMap`, `HashMap`, `LruHashMap`, and `PercpuHashMap`.
# No earlier name or signature changed.
# Minor 10 adds `atomic_add`, `FixedArray` and `MapValue.add` to the
# maps module and lets source-declared maps have struct keys and values, for
# which `Map` and its names accept more types than before. No
# earlier name changed, and every earlier use compiles as before.
SDK_SURFACE_MINOR = 10
SDK_VERSION = "%d.%d" % (SDK_SCHEMA_VERSION, SDK_SURFACE_MINOR)


def sdk_dir() -> str:
    """Return the packaged SDK import directory for ``-I`` use.

    This resolves through this package's own location, never the
    caller's working directory, so installed and checkout uses
    agree.
    """
    return os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "resources", "sdk"
    )
