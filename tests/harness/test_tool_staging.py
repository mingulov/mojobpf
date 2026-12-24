# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Which bpftool the guest suites accept, tested with fake tools.

These tests write small launchers and run them. The guard of the unit
lane refuses that, so they belong to the package lane.
"""

import hashlib
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import tool_admission  # noqa: E402


def _write_tool(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("#!/bin/sh\n" + text + "\n")
    os.chmod(path, 0o755)


def _sha256(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _reviewed_launcher(tmp_path, monkeypatch):
    """A bpftool that starts an image through a middle launcher.

    Both hops are links. Every start of the image adds a line to
    ``started``. Returns the environment to stage from.
    """
    image, good = str(tmp_path / "image"), str(tmp_path / "good")
    _write_tool(image, 'echo started >> "%s"\necho "bpftool v7.6.0"'
                % (tmp_path / "started"))
    os.symlink(image, tmp_path / "image-link")
    _write_tool(good, 'exec "%s" "$@"' % (tmp_path / "image-link"))
    os.symlink(good, tmp_path / "middle")
    _write_tool(tmp_path / "bpftool",
                'exec "%s" "$@"' % (tmp_path / "middle"))
    document = {
        "schema_version": 1, "status": "reviewed",
        "generated_by": "host fixture (independent record)",
        "bpftool": {"version": "bpftool v7.6.0",
                    "sha256": _sha256(tmp_path / "bpftool"),
                    "exec_sha256": _sha256(image)},
    }
    pins = tmp_path / "pins.json"
    pins.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setenv(tool_admission.BPFTOOL_PINS_ENV, str(pins))
    return {"PATH": "%s:/usr/bin:/bin" % tmp_path, "HOME": str(tmp_path)}


def _change_pins(tmp_path, **changes):
    path = tmp_path / "pins.json"
    document = {**json.loads(path.read_text()), **changes}
    path.write_text(json.dumps(
        {key: value for key, value in document.items() if value is not None}
    ))


def _refusal(env):
    try:
        tool_admission.stage_tool_pins(env)
    except tool_admission.ToolAdmissionError as exc:
        return str(exc)
    raise AssertionError("staging admitted an unreviewed bpftool")


def test_stage_refuses_unreviewed_tools_before_they_run(
    tmp_path, monkeypatch
):
    env = _reviewed_launcher(tmp_path, monkeypatch)
    for status in (None, "draft"):
        _change_pins(tmp_path, status=status)
        assert "status %r" % status in _refusal(env)
    _change_pins(tmp_path, status="reviewed", generated_by="consumer suite")
    assert "self-pin" in _refusal(env)
    _change_pins(tmp_path, generated_by="host fixture")
    monkeypatch.delenv(tool_admission.BPFTOOL_PINS_ENV)
    assert "reviewed pins" in _refusal(env)
    monkeypatch.setenv(
        tool_admission.BPFTOOL_PINS_ENV, str(tmp_path / "pins.json")
    )
    # Same version, other bytes: first the image, then the entry.
    for name in ("image", "bpftool"):
        path = tmp_path / name
        good = path.read_bytes()
        path.write_bytes(good + b"# replaced\n")
        assert "staging refused" in _refusal(env), name
        path.write_bytes(good)
    # A launcher whose target is unknown.
    _write_tool(tmp_path / "good", 'exec "$OTHER_TOOL" "$@"')
    assert "staging refused" in _refusal(env)
    assert not (tmp_path / "started").exists(), "a refused tool ran"


def test_prologue_refuses_a_tool_changed_after_staging(
    tmp_path, monkeypatch
):
    env = _reviewed_launcher(tmp_path, monkeypatch)
    pins = tool_admission.stage_tool_pins(env)
    assert [hop["path"] for hop in pins["chain"]] == [
        str(tmp_path / "middle")
    ], pins
    assert pins["exec_link"] == str(tmp_path / "image-link"), pins
    started = (tmp_path / "started").read_text()
    script = tmp_path / "prologue.sh"
    script.write_text(tool_admission.render_prologue(pins) + "\n")

    def run():
        done = subprocess.run(
            ["/bin/bash", "--norc", str(script)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True,
            timeout=60, env={"PATH": "/usr/bin:/bin"},
        )
        return done.returncode, done.stdout

    code, text = run()
    assert code == 0, text
    for name, refusal in (("bpftool", "BPFTOOL-PIN-MISMATCH"),
                          ("good", "BPFTOOL-CHAIN-MISMATCH"),
                          ("image", "BPFTOOL-EXEC-MISMATCH")):
        path = tmp_path / name
        good = path.read_bytes()
        path.write_bytes(good + b"# replaced\n")
        code, text = run()
        assert code != 0 and refusal in text, (name, code, text)
        path.write_bytes(good)
    # The recorded files stay as they are, only a link moves.
    _write_tool(tmp_path / "other", "exit 0")
    for name, refusal in (("middle", "BPFTOOL-CHAIN-MISMATCH"),
                          ("image-link", "BPFTOOL-EXEC-MISMATCH")):
        link = tmp_path / name
        target = os.readlink(link)
        link.unlink()
        link.symlink_to(tmp_path / "other")
        code, text = run()
        assert code != 0 and refusal in text, (name, code, text)
        link.unlink()
        link.symlink_to(target)
    assert run()[0] == 0
    assert (tmp_path / "started").read_text() == started


def test_stage_admits_a_tool_without_a_launcher(tmp_path, monkeypatch):
    env = _reviewed_launcher(tmp_path, monkeypatch)
    (tmp_path / "bpftool").unlink()
    os.symlink(tmp_path / "image", tmp_path / "bpftool")
    _change_pins(tmp_path, bpftool={
        "version": "bpftool v7.6.0", "exec_sha256": None,
        "sha256": _sha256(tmp_path / "image"),
    })
    pins = tool_admission.stage_tool_pins(env)
    assert pins["path"] == str(tmp_path / "image"), pins
    assert pins["chain"] == [] and pins["exec_path"] is None, pins
