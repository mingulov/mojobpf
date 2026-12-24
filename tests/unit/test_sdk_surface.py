# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Unit tests for the versioned Mojo SDK surface.

Pins the ``mojobpf`` Mojo package export list (modules, names,
signatures, versions) against the packaged tree and ties the SDK
document's test citations to live definitions. Any surface
drift fails here until the export list, the version, and the
document are reviewed together.

Deterministic on any host: only the standard library plus pytest's
plain function collection. The genuine-frontend import negatives
live in the packaging compatibility suite, which owns a compiler.

Runnable under pytest (``python3 -m pytest tests/unit`` from the
repository root) or directly (``python3
tests/unit/test_sdk_surface.py``).
"""

import os
import re
import sys
import tomllib

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"
    ),
)
sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "harness"
    ),
)

import mojobpf  # noqa: E402
from mojobpf import sdk as sdk_module  # noqa: E402
import sdk_surface  # noqa: E402

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
SDK_ROOT = os.path.join(
    REPO_ROOT, "src", "mojobpf", "resources", "sdk"
)
SDK_DOC = os.path.join(REPO_ROOT, "docs", "sdk.md")

def test_sdk_version_pinned():
    assert sdk_module.SDK_SCHEMA_VERSION == 1
    assert sdk_module.SDK_SURFACE_MINOR == 10
    assert sdk_module.SDK_VERSION == "1.10"
    assert sdk_module.SDK_VERSION == "%d.%d" % (
        sdk_module.SDK_SCHEMA_VERSION,
        sdk_module.SDK_SURFACE_MINOR,
    )
    assert re.match(r"^[0-9]+\.[0-9]+$", sdk_module.SDK_VERSION)


def test_skb_helpers_exported():
    names = sdk_surface.SDK_EXPORTS["helpers"]
    for name in (
        "BPF_FUNC_skb_load_bytes",
        "BPF_FUNC_skb_store_bytes",
        "bpf_skb_load_bytes",
        "bpf_skb_store_bytes",
    ):
        assert name in names, name
    signatures = sdk_surface.SDK_SIGNATURES["helpers"]
    assert signatures["BPF_FUNC_skb_load_bytes"] == (
        "BPF_FUNC_skb_load_bytes = 26"
    )
    assert signatures["BPF_FUNC_skb_store_bytes"] == (
        "BPF_FUNC_skb_store_bytes = 9"
    )
    assert signatures["bpf_skb_load_bytes"] == (
        "@inline(.always) "
        "def bpf_skb_load_bytes( "
        "ctx: MutPointer[UInt8, MutAnyOrigin], "
        "offset: Int32, "
        "to: MutPointer[UInt32, MutAnyOrigin], "
        "length: Int32, ) -> Int64:"
    )
    assert signatures["bpf_skb_store_bytes"] == (
        "@inline(.always) "
        "def bpf_skb_store_bytes( "
        "ctx: MutPointer[UInt8, MutAnyOrigin], "
        "offset: Int32, "
        "src: MutPointer[UInt32, MutAnyOrigin], "
        "length: Int32, "
        "flags: Int64, ) -> Int64:"
    )


def test_tool_version_matches_packaging():
    assert mojobpf.__version__ == "1.1.0"
    with open(
        os.path.join(REPO_ROOT, "pyproject.toml"), "rb"
    ) as handle:
        project = tomllib.load(handle)["project"]
    assert project["name"] == "mojobpf"
    assert project["version"] == mojobpf.__version__


def test_export_list_matches_tree():
    parsed = sdk_surface.parse_sdk_surface(SDK_ROOT)
    assert tuple(sorted(parsed)) == sdk_surface.SDK_MODULES
    assert tuple(sorted(sdk_surface.SDK_EXPORTS)) == (
        sdk_surface.SDK_MODULES
    )
    assert tuple(sorted(sdk_surface.SDK_SIGNATURES)) == (
        sdk_surface.SDK_MODULES
    )
    for module in sdk_surface.SDK_MODULES:
        assert parsed[module].names == (
            sdk_surface.SDK_EXPORTS[module]
        ), module
        assert parsed[module].signatures == (
            sdk_surface.SDK_SIGNATURES[module]
        ), module


def test_export_list_internally_consistent():
    for module in sdk_surface.SDK_MODULES:
        names = sdk_surface.SDK_EXPORTS[module]
        assert isinstance(names, tuple), module
        assert tuple(sorted(names)) == names, module
        assert len(set(names)) == len(names), module
        signatures = sdk_surface.SDK_SIGNATURES[module]
        for name in names:
            assert name in signatures, (module, name)
        for key in signatures:
            top = re.split(r"[.,]", key)[0]
            assert top in names, (module, key)


def test_no_underscore_names_exported():
    for module in sdk_surface.SDK_MODULES:
        assert not module.startswith("_"), module
        for name in sdk_surface.SDK_EXPORTS[module]:
            assert not name.startswith("_"), (module, name)
        for key in sdk_surface.SDK_SIGNATURES[module]:
            if "." in key and key.startswith(("MapValue.", "FixedArray.")):
                if key.endswith("__"):
                    continue  # operators such as `value[]` and `len()`
            assert not key.split(".")[-1].startswith("_"), (
                module, key,
            )
    package = os.path.join(SDK_ROOT, "mojobpf")
    for entry in sorted(os.listdir(package)):
        assert not entry.startswith("_"), entry
        assert entry.endswith(".mojo"), entry


def test_sdk_doc_citations_resolve():
    with open(SDK_DOC, encoding="utf-8") as handle:
        text = handle.read()
    tokens = sorted(
        set(re.findall(r"`(tests/\S+?\.py::\S+?)`", text))
    )
    assert tokens, "docs/sdk.md must cite runnable tests"
    for token in tokens:
        path, _, name = token.partition("::")
        full = os.path.join(REPO_ROOT, path)
        assert os.path.isfile(full), token
        with open(full, encoding="utf-8") as handle:
            body = handle.read()
        assert re.search(
            r"^def %s\(" % re.escape(name), body, re.M
        ), token


def _direct_run():
    if not __debug__:
        print("REFUSED: must not run under python -O (asserts stripped)")
        return 2
    failures = 0
    names = sorted(
        name
        for name in globals()
        if name.startswith("test_") and callable(globals()[name])
    )
    for name in names:
        try:
            globals()[name]()
        except Exception:
            failures += 1
            print("FAIL %s" % name)
            import traceback

            traceback.print_exc()
        else:
            print("ok %s" % name)
    print("%d tests, %d failures" % (len(names), failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(_direct_run())
