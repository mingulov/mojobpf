# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""check/build toolchain agreement (O-8 back-to-back regression).

F-21: ``check`` and ``build`` disagreed on one lockfile plus
environment (``check`` refused the python pin while ``build``
passed). The contract now: mojo/llc/bpftool are hash-pinned
identically in both verbs (same exit, same per-code refusal
lines), and python is the ambient running interpreter --
observed and reported, never a hash gate. Every agreement test
below runs ``check`` and ``build`` back-to-back in ONE fixture
environment and asserts identical toolchain verdicts, plus the
O-8 CLI surface (``doctor --strict``, ``--version``, no
``present (None)``). Deliberately out of scope: diagnostic
ordering across fault classes (no consumer pins it; per-code
lines are byte-identical), and pre-admission failure report
shape -- an unloadable lockfile or a failed distribution
binding (probe reports discovery state, admission fails fast,
each pinned by its own layer contract; both exit 3 with the
blocking diagnostic present).

Standard library only. Sibling fixture helpers are imported from
the CLI test module (unique names resolve through sys.path).
"""

import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile

import pytest

from test_build_commands import (  # noqa: E402
    ADAPTER_OK_FIXTURE,
    run_cli,
    write_executable,
    write_lockfile,
    write_project,
    write_tool_bindir,
)

from mojobpf import __version__ as TOOL_VERSION  # noqa: E402
from mojobpf import build as build_module  # noqa: E402
from mojobpf import cli as cli_module  # noqa: E402
from mojobpf import toolchain as toolchain_module  # noqa: E402
from mojobpf.sdk import SDK_VERSION  # noqa: E402
from mojobpf.toolchain import (  # noqa: E402
    GATED_TOOLS,
    REQUIRED_TOOLS,
    ToolchainConfig,
    probe_toolchain,
)

LOWERER = "mojobpf-lower"

_DECOY_PYTHON_VERSION = "Python 0.0-decoy"


def _write_adapter(parent):
    adapter = os.path.join(parent, "adapter-ok.py")
    write_executable(adapter, ADAPTER_OK_FIXTURE)
    return adapter


def _lowerer_script(version, interface=2):
    return (
        "#!/bin/sh\necho '%s'\necho '  MojoBPF lowering interface %d'\n"
        % (version, interface)
    )


def _strict_bindir(parent):
    """Fixture tools plus the two that the packaged adapter runs."""
    bindir = write_tool_bindir(parent)
    write_executable(
        os.path.join(bindir, LOWERER), _lowerer_script("lower 9.9")
    )
    write_executable(
        os.path.join(bindir, "opt"), "#!/bin/sh\necho opt 9.9\n"
    )
    write_executable(
        os.path.join(bindir, "llvm-config"),
        "#!/bin/sh\necho '%s'\n" % bindir,
    )
    return bindir


@pytest.fixture(autouse=True)
def _own_opt(monkeypatch):
    """The opt of a test is the one beside its llvm-config."""
    monkeypatch.delenv("MOJOBPF_OPT", raising=False)
    monkeypatch.delenv("MOJOBPF_LLVM_CONFIG", raising=False)


def _mbpf_lines(err, code):
    return [
        line for line in err.splitlines() if line.startswith(code + " ")
    ]


def test_gated_sets_match():
    assert set(GATED_TOOLS) == {"mojo", "llc", "bpftool"}
    assert (
        set(build_module.REQUIRED_BUILD_TOOLS) == set(GATED_TOOLS)
    )
    assert "python" in REQUIRED_TOOLS
    assert "python" not in GATED_TOOLS


def test_python_is_ambient_observed_never_probed():
    parent = tempfile.mkdtemp(prefix="agree-pyobs-")
    bindir = write_tool_bindir(
        parent, extra=(("python3", _DECOY_PYTHON_VERSION),)
    )
    lockfile = write_lockfile(parent, bindir)
    report = probe_toolchain(
        ToolchainConfig(lockfile_path=lockfile, search_paths=(bindir,))
    )
    python = next(
        tool for tool in report.tools if tool.name == "python"
    )
    # The PATH decoy is never resolved, probed, or reported: the
    # observation is the running interpreter itself.
    assert python.status == "present", python
    assert python.version == platform.python_version(), python
    assert python.version != _DECOY_PYTHON_VERSION, python
    assert python.path == os.path.realpath(sys.executable), python
    assert python.execution is None, python
    assert python.dialect is None, python
    assert report.supported is True
    assert report.lockfile_status == "matched"


def test_back_to_back_all_matched_passes():
    parent = tempfile.mkdtemp(prefix="agree-match-")
    manifest_path, out_dir = write_project(parent)
    bindir = write_tool_bindir(
        parent, extra=(("python3", _DECOY_PYTHON_VERSION),)
    )
    adapter = _write_adapter(parent)
    lockfile = write_lockfile(parent, bindir)
    check_code, check_out, check_err = run_cli(
        [
            "check", "--manifest", manifest_path,
            "--lockfile", lockfile, "--adapter", adapter,
        ],
        path=bindir,
    )
    build_code, build_out, build_err = run_cli(
        [
            "build", "--manifest", manifest_path,
            "--out-dir", out_dir, "--adapter", adapter,
            "--lockfile", lockfile,
        ],
        path=bindir,
    )
    assert (check_code, build_code) == (
        cli_module.EXIT_OK, cli_module.EXIT_OK,
    ), (check_out, check_err, build_out, build_err)
    assert "compile OK" in check_out, check_out
    assert "built " in build_out, build_out
    assert "(None)" not in check_out, check_out
    assert "(None)" not in build_out, build_out


def test_compile_only_lock_ignores_only_an_unpinned_loader(tmp_path):
    """Local compile admission is an explicit lock purpose, not a fallback."""
    manifest, out_dir = write_project(str(tmp_path))
    bindir = write_tool_bindir(str(tmp_path))
    adapter = _write_adapter(str(tmp_path))
    lock = write_lockfile(str(tmp_path), bindir, tools_pinned=("mojo", "llc"))
    with open(lock, encoding="utf-8") as handle:
        record = json.load(handle)
    record["purpose"] = "compile-only"
    marker = tmp_path / "loader-ran"
    write_executable(os.path.join(bindir, "bpftool"),
                     "#!/bin/sh\n: > '%s'\nexit 1\n" % marker)
    commands = [
        ["check", "--manifest", manifest, "--adapter", adapter],
        ["build", "--manifest", manifest, "--adapter", adapter, "--out-dir", out_dir],
    ]
    for expected in [0, cli_module.EXIT_ENVIRONMENT]:
        (tmp_path / "toolchains.lock.json").write_text(json.dumps(record))
        for cmd in commands:
            code, out, err = run_cli(cmd + ["--lockfile", lock], path=bindir)
            assert code == expected, (cmd, out, err)
            if expected == 0:
                assert "bpftool" not in out
            else:
                assert "MBPF102" in err, err
        assert not marker.exists()
        # A supplied loader pin must be verified, even in local compile mode.
        record["tools"]["bpftool"] = {"version": "bad", "sha256": "0" * 64}


def test_portable_bootstrap_does_not_repin_a_changed_compiler(tmp_path, monkeypatch):
    import importlib.util
    from pathlib import Path
    import pytest

    script = Path(__file__).resolve().parents[2] / "quickstart/counter.py"
    spec = importlib.util.spec_from_file_location("first_user_counter", script)
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)
    monkeypatch.setattr(driver, "command", lambda *args, **kwargs: "test compiler\n")
    paths = {name: tmp_path / name for name in ("llc", "llvm-config", "opt", "lib", "header", "lower", "mojo")}
    for path in paths.values():
        path.write_bytes(b"first measured build")
    selected = ("22.1.8", {n: paths[n] for n in ("llc", "llvm-config", "opt")},
                paths["lib"], paths["header"], paths["lower"])
    lock = driver.local_lock(tmp_path, paths["mojo"], selected)
    original = lock.read_bytes()
    paths["llc"].write_bytes(b"an unreviewed replacement")
    with pytest.raises(driver.SetupError, match="differs"):
        driver.local_lock(tmp_path, paths["mojo"], selected)
    assert lock.read_bytes() == original


def test_back_to_back_mojo_mismatch_refuses_identically():
    parent = tempfile.mkdtemp(prefix="agree-mismatch-")
    manifest_path, out_dir = write_project(parent)
    bindir = write_tool_bindir(parent)
    adapter = _write_adapter(parent)
    lockfile = write_lockfile(
        parent,
        bindir,
        pins={"mojo": ("Mojo 0.0.0 (wrong)", "0" * 64)},
    )
    check_code, check_out, check_err = run_cli(
        [
            "check", "--manifest", manifest_path,
            "--lockfile", lockfile, "--adapter", adapter,
        ],
        path=bindir,
    )
    build_code, _, build_err = run_cli(
        [
            "build", "--manifest", manifest_path,
            "--out-dir", out_dir, "--adapter", adapter,
            "--lockfile", lockfile,
        ],
        path=bindir,
    )
    assert (check_code, build_code) == (
        cli_module.EXIT_ENVIRONMENT, cli_module.EXIT_ENVIRONMENT,
    ), (check_err, build_err)
    check_lines = _mbpf_lines(check_err, "MBPF102")
    build_lines = _mbpf_lines(build_err, "MBPF102")
    assert len(check_lines) == 1, check_err
    assert check_lines == build_lines, (check_err, build_err)
    assert "version unknown: not probed" in check_out, check_out
    assert "(None)" not in check_out, check_out


def test_back_to_back_bpftool_missing_refuses_identically():
    parent = tempfile.mkdtemp(prefix="agree-bpfmiss-")
    manifest_path, out_dir = write_project(parent)
    bindir = write_tool_bindir(parent)
    adapter = _write_adapter(parent)
    lockfile = write_lockfile(parent, bindir)
    os.remove(os.path.join(bindir, "bpftool"))
    check_code, _, check_err = run_cli(
        [
            "check", "--manifest", manifest_path,
            "--lockfile", lockfile, "--adapter", adapter,
        ],
        path=bindir,
    )
    build_code, _, build_err = run_cli(
        [
            "build", "--manifest", manifest_path,
            "--out-dir", out_dir, "--adapter", adapter,
            "--lockfile", lockfile,
        ],
        path=bindir,
    )
    assert (check_code, build_code) == (
        cli_module.EXIT_ENVIRONMENT, cli_module.EXIT_ENVIRONMENT,
    ), (check_err, build_err)
    check_lines = _mbpf_lines(check_err, "MBPF103")
    build_lines = _mbpf_lines(build_err, "MBPF103")
    assert len(check_lines) == 1, check_err
    assert check_lines == build_lines, (check_err, build_err)


def test_back_to_back_bpftool_mismatch_refuses_identically():
    parent = tempfile.mkdtemp(prefix="agree-bpfmatch-")
    manifest_path, out_dir = write_project(parent)
    bindir = write_tool_bindir(parent)
    adapter = _write_adapter(parent)
    lockfile = write_lockfile(
        parent,
        bindir,
        pins={"bpftool": ("bpftool wrong", "0" * 64)},
    )
    check_code, _, check_err = run_cli(
        [
            "check", "--manifest", manifest_path,
            "--lockfile", lockfile, "--adapter", adapter,
        ],
        path=bindir,
    )
    build_code, _, build_err = run_cli(
        [
            "build", "--manifest", manifest_path,
            "--out-dir", out_dir, "--adapter", adapter,
            "--lockfile", lockfile,
        ],
        path=bindir,
    )
    assert (check_code, build_code) == (
        cli_module.EXIT_ENVIRONMENT, cli_module.EXIT_ENVIRONMENT,
    ), (check_err, build_err)
    check_lines = _mbpf_lines(check_err, "MBPF102")
    build_lines = _mbpf_lines(build_err, "MBPF102")
    assert len(check_lines) == 1, check_err
    assert check_lines == build_lines, (check_err, build_err)


def test_back_to_back_relative_lockfile_matches():
    parent = tempfile.mkdtemp(prefix="agree-rellock-")
    manifest_path, out_dir = write_project(parent)
    bindir = write_tool_bindir(parent)
    adapter = _write_adapter(parent)
    lockfile = write_lockfile(
        parent,
        bindir,
        pins={"bpftool": ("bpftool wrong", "0" * 64)},
    )
    # A relative spelling must not change refusal lines: check
    # probes the same absolute path build admits.
    relative = os.path.relpath(lockfile)
    check_code, _, check_err = run_cli(
        [
            "check", "--manifest", manifest_path,
            "--lockfile", relative, "--adapter", adapter,
        ],
        path=bindir,
    )
    build_code, _, build_err = run_cli(
        [
            "build", "--manifest", manifest_path,
            "--out-dir", out_dir, "--adapter", adapter,
            "--lockfile", relative,
        ],
        path=bindir,
    )
    assert (check_code, build_code) == (
        cli_module.EXIT_ENVIRONMENT, cli_module.EXIT_ENVIRONMENT,
    ), (check_err, build_err)
    check_lines = _mbpf_lines(check_err, "MBPF102")
    build_lines = _mbpf_lines(build_err, "MBPF102")
    assert len(check_lines) == 1, check_err
    assert check_lines == build_lines, (check_err, build_err)


def test_back_to_back_combined_faults_report_identically():
    parent = tempfile.mkdtemp(prefix="agree-combined-")
    manifest_path, out_dir = write_project(parent)
    bindir = write_tool_bindir(parent)
    adapter = _write_adapter(parent)
    lockfile = write_lockfile(
        parent,
        bindir,
        pins={"bpftool": ("bpftool wrong", "0" * 64)},
    )
    os.remove(os.path.join(bindir, "mojo"))
    check_code, _, check_err = run_cli(
        [
            "check", "--manifest", manifest_path,
            "--lockfile", lockfile, "--adapter", adapter,
        ],
        path=bindir,
    )
    build_code, _, build_err = run_cli(
        [
            "build", "--manifest", manifest_path,
            "--out-dir", out_dir, "--adapter", adapter,
            "--lockfile", lockfile,
        ],
        path=bindir,
    )
    assert (check_code, build_code) == (
        cli_module.EXIT_ENVIRONMENT, cli_module.EXIT_ENVIRONMENT,
    ), (check_err, build_err)
    # One fault class must not hide the other in either verb:
    # both refuse with the same two diagnostics.
    for code in ("MBPF102", "MBPF103"):
        check_lines = _mbpf_lines(check_err, code)
        build_lines = _mbpf_lines(build_err, code)
        assert len(check_lines) == 1, (code, check_err)
        assert check_lines == build_lines, (
            code, check_err, build_err,
        )


def test_back_to_back_unloadable_lockfile_refuses_together():
    parent = tempfile.mkdtemp(prefix="agree-badlock-")
    manifest_path, out_dir = write_project(parent)
    bindir = write_tool_bindir(parent)
    adapter = _write_adapter(parent)
    lockfile = os.path.join(parent, "toolchains.lock.json")
    with open(lockfile, "w", encoding="utf-8") as handle:
        handle.write("{not json\n")
    check_code, _, check_err = run_cli(
        [
            "check", "--manifest", manifest_path,
            "--lockfile", lockfile, "--adapter", adapter,
        ],
        path=bindir,
    )
    build_code, _, build_err = run_cli(
        [
            "build", "--manifest", manifest_path,
            "--out-dir", out_dir, "--adapter", adapter,
            "--lockfile", lockfile,
        ],
        path=bindir,
    )
    # An unloadable lockfile has no pins to agree on; both
    # verbs refuse with MBPF104 present (check additionally
    # reports discovery state, build fails fast -- each per
    # its deliberate layer contract).
    assert (check_code, build_code) == (
        cli_module.EXIT_ENVIRONMENT, cli_module.EXIT_ENVIRONMENT,
    ), (check_err, build_err)
    assert "MBPF104" in check_err, check_err
    assert "MBPF104" in build_err, build_err


def test_back_to_back_failed_distribution_refuses_together():
    parent = tempfile.mkdtemp(prefix="agree-dist-")
    manifest_path, out_dir = write_project(parent)
    bindir = write_tool_bindir(parent)
    adapter = _write_adapter(parent)
    lockfile = write_lockfile(parent, bindir)
    with open(lockfile, encoding="utf-8") as handle:
        document = json.load(handle)
    document["distribution"] = {
        "file": "dist.txt", "sha256": "0" * 64,
    }
    with open(lockfile, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    empty = tempfile.mkdtemp(prefix="empty-path-", dir=parent)
    check_code, _, check_err = run_cli(
        [
            "check", "--manifest", manifest_path,
            "--lockfile", lockfile, "--adapter", adapter,
        ],
        path=empty,
    )
    build_code, _, build_err = run_cli(
        [
            "build", "--manifest", manifest_path,
            "--out-dir", out_dir, "--adapter", adapter,
            "--lockfile", lockfile,
        ],
        path=empty,
    )
    # The failed distribution binding blocks admission in both
    # verbs (exit 3, MBPF102 naming it); check additionally
    # reports the missing tools, build fails fast.
    assert (check_code, build_code) == (
        cli_module.EXIT_ENVIRONMENT, cli_module.EXIT_ENVIRONMENT,
    ), (check_err, build_err)
    for err in (check_err, build_err):
        lines = _mbpf_lines(err, "MBPF102")
        assert len(lines) == 1, err
        assert "distribution" in lines[0], err


def test_back_to_back_python_drift_ignored():
    parent = tempfile.mkdtemp(prefix="agree-pydrift-")
    manifest_path, out_dir = write_project(parent)
    bindir = write_tool_bindir(
        parent, extra=(("python3", _DECOY_PYTHON_VERSION),)
    )
    adapter = _write_adapter(parent)
    # A present-but-wrong python pin plus a decoy binary: both
    # verbs must ignore every python input and pass.
    lockfile = write_lockfile(
        parent,
        bindir,
        pins={"python": ("Python 0.0-wrong", "0" * 64)},
        tools_pinned=("mojo", "llc", "bpftool", "python"),
    )
    check_code, _, check_err = run_cli(
        [
            "check", "--manifest", manifest_path,
            "--lockfile", lockfile, "--adapter", adapter,
        ],
        path=bindir,
    )
    build_code, _, build_err = run_cli(
        [
            "build", "--manifest", manifest_path,
            "--out-dir", out_dir, "--adapter", adapter,
            "--lockfile", lockfile,
        ],
        path=bindir,
    )
    assert (check_code, build_code) == (
        cli_module.EXIT_OK, cli_module.EXIT_OK,
    ), (check_err, build_err)


def test_doctor_strict_gates_presence_by_default():
    parent = tempfile.mkdtemp(prefix="agree-strict-")
    bindir = _strict_bindir(parent)
    code, out, _ = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "strict: gating on required-tool presence only" in out
    os.remove(os.path.join(bindir, "bpftool"))
    code, out, err = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_ENVIRONMENT, (out, err)
    assert "MBPF103" in err, err
    # The default contract is unchanged: exit 0 plus the
    # explicit not-ready line.
    code, out, _ = run_cli(["doctor"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "exit 0 does not mean ready" in out, out


def test_doctor_strict_qualifies_pins_with_lockfile():
    parent = tempfile.mkdtemp(prefix="agree-strictlock-")
    bindir = _strict_bindir(parent)
    lockfile = os.path.join(parent, "local.lock.json")
    assert _lock(lockfile, bindir)[0] == cli_module.EXIT_OK
    code, out, _ = run_cli(
        ["doctor", "--strict", "--lockfile", lockfile], path=bindir
    )
    assert code == cli_module.EXIT_OK, out
    assert "strict: gating on required tools" in out, out
    assert "gating this verdict" in out, out
    assert "never here" not in out, out
    bad_lock = write_lockfile(
        parent,
        bindir,
        name="bad.lock.json",
        pins={"llc": ("llc wrong", "0" * 64)},
    )
    code, _, err = run_cli(
        ["doctor", "--strict", "--lockfile", bad_lock], path=bindir
    )
    assert code == cli_module.EXIT_ENVIRONMENT, err
    assert "MBPF102" in err, err
    code, out, _ = run_cli(
        ["doctor", "--lockfile", bad_lock], path=bindir
    )
    assert code == cli_module.EXIT_OK, out
    assert "version unknown: not probed" in out, out
    assert "(None)" not in out, out
    code, out, _ = run_cli(
        ["doctor", "--strict", "--lockfile", bad_lock, "--json"],
        path=bindir,
    )
    assert code == cli_module.EXIT_ENVIRONMENT, out
    document = json.loads(out)
    assert document["toolchain"]["lockfile_status"] == "mismatched"
    assert document["discovery_only"] is False, document
    os.remove(os.path.join(bindir, "mojo"))
    code, _, err = run_cli(
        ["doctor", "--strict", "--lockfile", bad_lock], path=bindir
    )
    assert code == cli_module.EXIT_ENVIRONMENT, err
    assert "MBPF103" in err and "MBPF102" in err, err


def test_doctor_strict_requires_the_lowerer(monkeypatch):
    monkeypatch.delenv("MOJOBPF_LOWER", raising=False)
    parent = tempfile.mkdtemp(prefix="agree-lower-")
    bindir = write_tool_bindir(parent)
    code, out, err = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_ENVIRONMENT, (out, err)
    assert "tool mojobpf-lower: missing" in out, out
    lines = [
        line for line in _mbpf_lines(err, "MBPF103")
        if "location: tool:mojobpf-lower" in line
    ]
    assert len(lines) == 1, err
    # Informational discovery still reports it and exits 0.
    code, out, _ = run_cli(["doctor"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "tool mojobpf-lower: missing" in out, out


LLVM_VERSION_SCRIPT = (
    "#!/bin/sh\n"
    "echo 'LLVM (http://llvm.org/):'\n"
    "echo '  LLVM version 22.1.8'\n"
    "echo '  MojoBPF lowering interface 2'\n"
)


def _digest(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def test_doctor_reports_version_and_hash_of_the_lowering_tools(monkeypatch):
    parent = tempfile.mkdtemp(prefix="agree-lowtools-")
    bindir = _strict_bindir(parent)
    paths = {name: os.path.join(bindir, name) for name in (LOWERER, "opt")}
    for path in paths.values():
        write_executable(path, LLVM_VERSION_SCRIPT)
    write_executable(
        os.path.join(bindir, "llvm-config"),
        "#!/bin/sh\necho '%s'\n" % bindir,
    )
    for name in ("MOJOBPF_LOWER", "MOJOBPF_OPT", "MOJOBPF_LLVM_CONFIG"):
        monkeypatch.delenv(name, raising=False)
    code, out, _ = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    for name, path in paths.items():
        assert (
            "tool %s: present LLVM version 22.1.8 at %s (sha256 %s)\n"
            % (name, path, _digest(path))
        ) in out, out
    _, out, _ = run_cli(["doctor", "--json"], path=bindir)
    document = json.loads(out)
    for key, name in (("lowerer", LOWERER), ("opt", "opt")):
        assert document[key] == {
            "path": paths[name],
            "sha256": _digest(paths[name]),
            "status": "present",
            "version": "LLVM version 22.1.8",
        }


def test_doctor_names_the_opt_a_build_would_run(monkeypatch):
    parent = tempfile.mkdtemp(prefix="agree-opt-")
    bindir = _strict_bindir(parent)
    chosen = os.path.join(parent, "chosen-opt")
    write_executable(chosen, LLVM_VERSION_SCRIPT)
    monkeypatch.delenv("MOJOBPF_LLVM_CONFIG", raising=False)
    monkeypatch.setenv("MOJOBPF_OPT", chosen)
    _, out, _ = run_cli(["doctor"], path=bindir)
    assert "tool opt: present LLVM version 22.1.8 at %s" % chosen in out
    # A program may be executable but not readable.
    with monkeypatch.context() as patch:
        real = toolchain_module.sha256_file

        def unreadable(path):
            if path == chosen:
                raise PermissionError(path)
            return real(path)

        patch.setattr(toolchain_module, "sha256_file", unreadable)
        _, out, _ = run_cli(["doctor"], path=bindir)
        assert "at %s (sha256 unreadable)\n" % chosen in out, out
    # The variable never falls back, and a build would stop there.
    monkeypatch.setenv("MOJOBPF_OPT", os.path.join(parent, "absent"))
    _, out, _ = run_cli(["doctor"], path=bindir)
    assert "tool opt: broken\n" in out, out
    monkeypatch.delenv("MOJOBPF_OPT")
    os.remove(os.path.join(bindir, "llvm-config"))
    _, out, _ = run_cli(["doctor"], path=bindir)
    assert "tool opt: missing\n" in out, out


@pytest.mark.parametrize("how, status, says", [
    ("no llvm-config", "missing", "llvm-config is not on PATH"),
    ("no opt", "missing", "names no directory with an opt"),
    ("bad variable", "broken", "MOJOBPF_OPT names an unusable opt"),
    ("does not run", "present version unknown", "did not run"),
])
def test_doctor_strict_fails_without_a_working_opt(
    monkeypatch, how, status, says
):
    parent = tempfile.mkdtemp(prefix="agree-noopt-")
    bindir = _strict_bindir(parent)
    monkeypatch.delenv("MOJOBPF_LOWER", raising=False)
    if how == "no llvm-config":
        os.remove(os.path.join(bindir, "llvm-config"))
    elif how == "no opt":
        os.remove(os.path.join(bindir, "opt"))
    elif how == "bad variable":
        monkeypatch.setenv("MOJOBPF_OPT", os.path.join(parent, "absent"))
    else:
        write_executable(
            os.path.join(bindir, "opt"), "#!/bin/sh\nexit 127\n"
        )
    code, out, err = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_ENVIRONMENT, (out, err)
    assert "tool opt: %s" % status in out, out
    line, = _mbpf_lines(err, "MBPF103")
    assert says in line and "location: tool:opt" in line, err
    assert "MOJOBPF_OPT" in line, err
    code, _, _ = run_cli(["doctor", "--strict", "--json"], path=bindir)
    assert code == cli_module.EXIT_ENVIRONMENT
    # Without --strict the report says that a build will fail.
    code, out, _ = run_cli(["doctor"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "note: a build will fail: " in out and says in out, out


def test_doctor_strict_fails_when_the_lowerer_does_not_run(monkeypatch):
    # For example after an upgrade removed the LLVM library it needs.
    parent = tempfile.mkdtemp(prefix="agree-badlower-")
    bindir = _strict_bindir(parent)
    monkeypatch.delenv("MOJOBPF_LOWER", raising=False)
    write_executable(
        os.path.join(bindir, LOWERER),
        "#!/bin/sh\nexit 127\n",
    )
    code, out, err = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_ENVIRONMENT, (out, err)
    line, = _mbpf_lines(err, "MBPF103")
    assert "did not run" in line and "tool:mojobpf-lower" in line, err
    code, out, _ = run_cli(["doctor"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "note: a build will fail: " in out and "did not run" in out


@pytest.mark.parametrize("script", [
    "#!/bin/sh\necho 'LLVM version 22.1.8'\n",  # MojoBPF 1.0
    _lowerer_script("LLVM version 22.1.8", interface=1),
    _lowerer_script("LLVM version 22.1.8", interface=20),
])
def test_doctor_strict_fails_with_the_lowerer_of_another_version(
    monkeypatch, script
):
    parent = tempfile.mkdtemp(prefix="agree-oldlower-")
    bindir = _strict_bindir(parent)
    monkeypatch.delenv("MOJOBPF_LOWER", raising=False)
    write_executable(os.path.join(bindir, LOWERER), script)
    code, out, err = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_ENVIRONMENT, (out, err)
    line, = _mbpf_lines(err, "MBPF103")
    assert "belongs to another version of MojoBPF" in line, err
    assert "build mojobpf-lower again" in line, err


def test_doctor_says_that_a_build_fails_without_the_lowerer(monkeypatch):
    parent = tempfile.mkdtemp(prefix="agree-nolower-")
    bindir = _strict_bindir(parent)
    os.remove(os.path.join(bindir, LOWERER))
    monkeypatch.delenv("MOJOBPF_LOWER", raising=False)
    code, out, _ = run_cli(["doctor"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "note: a build will fail: mojobpf-lower is not on PATH" in out


def test_doctor_reports_the_lowerer_a_build_would_run(monkeypatch):
    parent = tempfile.mkdtemp(prefix="agree-lowerenv-")
    bindir = _strict_bindir(parent)
    on_path = os.path.join(bindir, LOWERER)
    monkeypatch.delenv("MOJOBPF_LOWER", raising=False)
    code, out, _ = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "tool mojobpf-lower: present lower 9.9 at %s (" % on_path in out, (
        out
    )
    # The variable wins over PATH, and a bad value never falls back.
    chosen = os.path.join(parent, "chosen-lower")
    write_executable(chosen, _lowerer_script("lower 8.8"))
    monkeypatch.setenv("MOJOBPF_LOWER", chosen)
    code, out, _ = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "tool mojobpf-lower: present lower 8.8 at %s (" % chosen in out, (
        out
    )
    monkeypatch.setenv("MOJOBPF_LOWER", os.path.join(parent, "absent"))
    code, out, err = run_cli(
        ["doctor", "--strict", "--json"], path=bindir
    )
    assert code == cli_module.EXIT_ENVIRONMENT, (out, err)
    assert json.loads(out)["lowerer"] == {
        "path": None, "sha256": None, "status": "broken",
        "version": None,
    }, out


def test_doctor_notes_a_missing_modular_home(monkeypatch):
    # A note, not a gate: some Mojo installs need no variable.
    parent = tempfile.mkdtemp(prefix="agree-home-")
    bindir = _strict_bindir(parent)
    monkeypatch.delenv("MOJOBPF_LOWER", raising=False)
    monkeypatch.delenv("MODULAR_HOME", raising=False)
    code, out, _ = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "note: MODULAR_HOME is not set" in out, out
    monkeypatch.setenv("MODULAR_HOME", parent)
    code, out, _ = run_cli(["doctor", "--strict"], path=bindir)
    assert code == cli_module.EXIT_OK, out
    assert "MODULAR_HOME" not in out, out


def _lock(path, bindir, *extra):
    return run_cli(["lock", "--output", path, *extra], path=bindir)


def test_lock_pins_the_tools_that_doctor_then_qualifies():
    parent = tempfile.mkdtemp(prefix="agree-lock-")
    bindir = _strict_bindir(parent)
    path = os.path.join(parent, "local.lock.json")
    code, out, err = _lock(path, bindir)
    assert code == cli_module.EXIT_OK, err
    assert path in out, out
    code, out, err = run_cli(
        ["doctor", "--strict", "--lockfile", path], path=bindir
    )
    assert code == cli_module.EXIT_OK, (out, err)
    # A tool that changes after locking is refused.
    write_executable(os.path.join(bindir, "llc"), "#!/bin/sh\nexit 0\n")
    code, _, err = run_cli(
        ["doctor", "--strict", "--lockfile", path], path=bindir
    )
    assert code == cli_module.EXIT_ENVIRONMENT, err
    assert len(_mbpf_lines(err, "MBPF102")) == 1, err


def _llvm_bindir(parent):
    bindir = _strict_bindir(parent)
    write_executable(os.path.join(bindir, "llc"), LLVM_VERSION_SCRIPT)
    return bindir


def test_llc_is_shown_and_locked_with_its_version():
    parent = tempfile.mkdtemp(prefix="agree-llcversion-")
    bindir = _llvm_bindir(parent)
    _, out, _ = run_cli(["doctor"], path=bindir)
    assert "tool llc: present LLVM version 22.1.8 at " in out, out
    path = os.path.join(parent, "local.lock.json")
    code, out, err = _lock(path, bindir)
    assert code == cli_module.EXIT_OK, err
    assert "  llc: LLVM version 22.1.8\n" in out, out
    code, out, err = run_cli(
        ["doctor", "--strict", "--lockfile", path], path=bindir
    )
    assert code == cli_module.EXIT_OK, (out, err)
    assert "tool llc: present LLVM version 22.1.8 at " in out, out


@pytest.mark.parametrize("pin, accepted", [
    ("LLVM (http://llvm.org/):", True),
    ("LLVM version 22.1.8", True),
    ("LLVM version 22.1.7", False),
    ("LLVM", False),
])
def test_lock_from_before_the_llc_version_still_works(pin, accepted):
    """Up to 1.0.3 a lock has the headline of llc and not its version."""
    parent = tempfile.mkdtemp(prefix="agree-oldlock-")
    bindir = _llvm_bindir(parent)
    path = os.path.join(parent, "local.lock.json")
    assert _lock(path, bindir)[0] == cli_module.EXIT_OK
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    document["tools"]["llc"]["version"] = pin
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    code, out, err = run_cli(
        ["doctor", "--strict", "--lockfile", path], path=bindir
    )
    if accepted:
        assert code == cli_module.EXIT_OK, (out, err)
        assert "tool llc: present LLVM version 22.1.8 at " in out, out
    else:
        assert code == cli_module.EXIT_ENVIRONMENT, (out, err)
        assert "found version 'LLVM version 22.1.8'" in err, err


def test_lock_pins_the_packaged_adapter():
    parent = tempfile.mkdtemp(prefix="agree-lockadapter-")
    path = os.path.join(parent, "local.lock.json")
    code, _, err = _lock(path, write_tool_bindir(parent))
    assert code == cli_module.EXIT_OK, err
    with open(path, encoding="utf-8") as handle:
        pinned = json.load(handle)["adapter"]
    # The reviewed release lock pins the same shipped adapter files.
    root = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
    with open(
        os.path.join(root, "toolchains.lock.json"), encoding="utf-8"
    ) as handle:
        reviewed = json.load(handle)["adapter"]
    assert pinned["service_sha256"] == reviewed["service_sha256"]
    assert pinned["siblings"] == reviewed["siblings"]


def test_doctor_strict_fails_with_the_lock_file_of_another_version(
    monkeypatch
):
    parent = tempfile.mkdtemp(prefix="agree-oldlock-")
    bindir = _strict_bindir(parent)
    monkeypatch.delenv("MOJOBPF_LOWER", raising=False)
    path = os.path.join(parent, "local.lock.json")
    assert _lock(path, bindir)[0] == cli_module.EXIT_OK
    command = ["doctor", "--strict", "--lockfile", path]
    code, out, err = run_cli(command, path=bindir)
    assert code == cli_module.EXIT_OK, (out, err)
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    document["adapter"]["service_sha256"] = "0" * 64
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    code, out, err = run_cli(command, path=bindir)
    assert code == cli_module.EXIT_ENVIRONMENT, (out, err)
    line, = _mbpf_lines(err, "MBPF102")
    assert "mojobpf lock --force" in line, err


def test_lock_never_replaces_a_lockfile_silently():
    parent = tempfile.mkdtemp(prefix="agree-lockkeep-")
    bindir = write_tool_bindir(parent)
    path = os.path.join(parent, "local.lock.json")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("reviewed\n")
    code, _, err = _lock(path, bindir)
    assert code == cli_module.EXIT_USAGE, err
    assert "--force" in err, err
    with open(path, encoding="utf-8") as handle:
        assert handle.read() == "reviewed\n"
    code, _, err = _lock(path, bindir, "--force")
    assert code == cli_module.EXIT_OK, err
    with open(path, encoding="utf-8") as handle:
        assert set(json.load(handle)["tools"]) == set(GATED_TOOLS)


def test_lock_needs_every_tool():
    parent = tempfile.mkdtemp(prefix="agree-lockmiss-")
    bindir = write_tool_bindir(parent)
    os.remove(os.path.join(bindir, "bpftool"))
    path = os.path.join(parent, "local.lock.json")
    code, _, err = _lock(path, bindir)
    assert code == cli_module.EXIT_ENVIRONMENT, err
    assert len(_mbpf_lines(err, "MBPF103")) == 1, err
    assert not os.path.lexists(path)


def test_module_entry_point_matches_the_command():
    source = os.path.dirname(os.path.dirname(cli_module.__file__))
    done = subprocess.run(
        [sys.executable, "-B", "-m", "mojobpf", "--version"],
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "PYTHONPATH": source},
    )
    assert done.returncode == 0, done.stderr
    assert TOOL_VERSION in done.stdout, done.stdout


def test_version_flag_prints_tool_and_sdk():
    code, out, err = run_cli(["--version"])
    assert code == cli_module.EXIT_OK, err
    assert out.strip() == "mojobpf %s (sdk %s)" % (
        TOOL_VERSION, SDK_VERSION,
    ), out


def test_check_json_carries_ambient_python():
    parent = tempfile.mkdtemp(prefix="agree-jsonpy-")
    manifest_path, _ = write_project(parent)
    bindir = write_tool_bindir(
        parent, extra=(("python3", _DECOY_PYTHON_VERSION),)
    )
    code, out, err = run_cli(
        ["check", "--manifest", manifest_path, "--json"], path=bindir
    )
    assert code == cli_module.EXIT_ENVIRONMENT, out + err
    document = json.loads(out)
    tools = {
        item["name"]: item
        for item in document["toolchain"]["tools"]
    }
    assert tools["python"]["status"] == "present", tools["python"]
    assert tools["python"]["version"] == platform.python_version()
    assert tools["python"]["path"] == os.path.realpath(
        sys.executable
    )
