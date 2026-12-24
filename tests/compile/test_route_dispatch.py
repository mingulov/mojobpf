# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Warnings of the lowering, and a lowering that cannot run.

A missing or failing ``mojobpf-lower`` refuses the build. The lowering
and the LLVM verifier are stubs here; no toolchain is needed.

Runnable under pytest. Standard library only.
"""

import importlib.util
import json
import os
import stat
import sys
import tempfile

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
SERVICE = os.path.join(
    REPO_ROOT, "src", "mojobpf", "resources", "adapter", "adapter_service.py"
)

sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

from mojobpf import build as build_module  # noqa: E402


# ---------------------------------------------------------------------------
# What the driver takes from the service.
# ---------------------------------------------------------------------------

def _staged_output(root):
    path = os.path.join(root, "adapted.ll")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("; adapted\n")
    return path


def _interpret(response, root):
    diagnostics = []
    result = build_module._interpret_response(
        response, os.path.join(root, "response.json"), diagnostics,
        exit_code=0, adapter_dir=root,
    )
    return result, diagnostics


def test_driver_propagates_success_warnings():
    root = tempfile.mkdtemp(prefix="route-warn-")
    staged = _staged_output(root)
    result, diagnostics = _interpret({
        "schema_version": 1,
        "ok": True,
        "outputs": {"adapted_ir": staged},
        "diagnostics": [{
            "code": "MBPF340",
            "stage": "adapter.transform",
            "severity": "warning",
            "explanation": "a lookup has no null check",
            "location": os.path.join(root, "input.ll"),
            "remedy": "test the result",
        }],
    }, root)
    assert result == staged, diagnostics
    assert [item.code for item in diagnostics] == ["MBPF340"]
    assert diagnostics[0].severity == "warning"


# ---------------------------------------------------------------------------
# Service end to end: a lowering that cannot run.
# ---------------------------------------------------------------------------

MANIFEST = """\
[artifact]
kernel_license = "Apache-2.0 WITH LLVM-exception"
[[programs]]
entry = "xdp_entry"
program_type = "xdp"
section = "xdp"
"""


def _write_script(path, body):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


def _serve(root, monkeypatch, lower):
    """Run the service on one request; return its code and answer."""
    spec = importlib.util.spec_from_file_location("adapter_service", SERVICE)
    service = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(service)
    paths = {
        name: os.path.join(root, name)
        for name in ("input.ll", "mojobpf.toml", "out", "request.json",
                     "response.json")
    }
    with open(paths["input.ll"], "w", encoding="utf-8") as handle:
        handle.write("define i32 @xdp_entry(ptr %ctx) {\n  ret i32 2\n}\n")
    with open(paths["mojobpf.toml"], "w", encoding="utf-8") as handle:
        handle.write(MANIFEST)
    with open(paths["request.json"], "w", encoding="utf-8") as handle:
        json.dump({
            "schema_version": 1,
            "input_ir": paths["input.ll"],
            "manifest_path": paths["mojobpf.toml"],
            "profile_id": "linux-bpfel-v3",
            "output_dir": paths["out"],
            "diagnostic_mode": "text",
        }, handle)
    monkeypatch.setenv(
        "MOJOBPF_OPT",
        _write_script(os.path.join(root, "opt"), "#!/bin/sh\nexit 0\n"),
    )
    if lower is None:
        monkeypatch.delenv(service.LOWER_ENV, raising=False)
        monkeypatch.setenv("PATH", root)  # no mojobpf-lower here
    else:
        monkeypatch.setenv(service.LOWER_ENV, lower)
    code = service.handle_request(paths["request.json"], paths["response.json"])
    with open(paths["response.json"], encoding="utf-8") as handle:
        return code, json.load(handle)


def _assert_refused(code, document):
    assert code == 1, document
    assert document["ok"] is False and document["outputs"] == {}, document
    codes = [item["code"] for item in document["diagnostics"]]
    assert codes == ["MBPF219"], document


def test_service_without_lower_refuses(monkeypatch):
    root = tempfile.mkdtemp(prefix="svc-nolower-")
    _assert_refused(*_serve(root, monkeypatch, None))


def test_service_lower_failure_refuses(monkeypatch):
    root = tempfile.mkdtemp(prefix="svc-badlower-")
    lower = _write_script(
        os.path.join(root, "mojobpf-lower"),
        '#!/bin/sh\necho "lower: hostile input rejected" >&2\nexit 3\n',
    )
    _assert_refused(*_serve(root, monkeypatch, lower))
