# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Host-side unit tests for the B1 tool-admission helper.

Pin loading, staging admission and prologue rendering are
used by every guest suite; these tests pin their refusals and the
harness-flag builders.
"""

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)))
)

import tool_admission


def _direct_pins():
    return {
        "path": "/usr/bin/bpftool",
        "sha256": "1" * 64,
        "exec_path": None,
        "exec_link": None,
        "exec_sha256": None,
        "chain": [],
        "version": "bpftool v7.6.0",
    }


def _launcher_pins():
    pins = _direct_pins()
    pins["exec_path"] = "/usr/lib/bpftool-image"
    pins["exec_link"] = "/usr/bin/bpftool-link"
    pins["exec_sha256"] = "2" * 64
    pins["chain"] = [
        {
            "path": "/usr/bin/bpftool-link",
            "realpath": "/usr/lib/bpftool-image",
            "sha256": "3" * 64,
        }
    ]
    return pins


def test_harness_argv_direct_entry_omits_exec_flag():
    argv = tool_admission.harness_argv(
        _direct_pins(), pin_path="/sys/fs/bpf/p/prog",
        owned_root="/sys/fs/bpf", ownership_token="tok",
    )
    assert argv == [
        "--pin-path", "/sys/fs/bpf/p/prog",
        "--owned-root", "/sys/fs/bpf",
        "--ownership-token", "tok",
        "--bpftool", "/usr/bin/bpftool",
        "--bpftool-sha256", "1" * 64,
        "--bpftool-version", "bpftool v7.6.0",
    ]


def test_harness_argv_launcher_carries_exec_hash_verbatim():
    argv = tool_admission.harness_argv(
        _launcher_pins(), pin_path="/sys/fs/bpf/p/prog",
        owned_root="/sys/fs/bpf", ownership_token="tok",
    )
    assert "--bpftool-exec-sha256" in argv
    pos = argv.index("--bpftool-exec-sha256")
    assert argv[pos + 1] == "2" * 64
    # Exec flag sits between the entry hash and the version.
    assert argv.index("--bpftool-sha256") < pos
    assert pos < argv.index("--bpftool-version")


def test_render_harness_flags_quotes_but_keeps_vars_live():
    fragment = tool_admission.render_harness_flags(
        _direct_pins(), pin_path="$pin", owned_root="/sys/fs/bpf",
        ownership_token="xdp-$tag",
    )
    # Shell variables stay double-quoted (expand per case).
    assert '--pin-path "$pin"' in fragment
    assert '--ownership-token "xdp-$tag"' in fragment
    assert "--bpftool-sha256 %s" % ("1" * 64) in fragment


def test_render_harness_flags_refuses_quote_dollar_mix():
    try:
        tool_admission.render_harness_flags(
            _direct_pins(), pin_path='a$"b', owned_root="/sys/fs/bpf",
            ownership_token="tok",
        )
    except tool_admission.ToolAdmissionError as exc:
        assert "both $ and quote" in str(exc), exc
    else:
        raise AssertionError("half-quoted value admitted")


def test_render_harness_flags_quote_pins_metadata_literally():
    pins = _direct_pins()
    pins["path"] = "/opt/$weird/bpftool"
    fragment = tool_admission.render_harness_flags(
        pins, pin_path="$pin", owned_root="/sys/fs/bpf",
        ownership_token="xdp-$tag",
    )
    assert "--bpftool '/opt/$weird/bpftool'" in fragment


def test_render_harness_flags_quote_literal_templates_safely():
    for literal in ('a"b', "abc\\", "a b", "plain", "xdp-`id`", "we`ird"):
        fragment = tool_admission.render_harness_flags(
            _direct_pins(), pin_path="$pin",
            owned_root="/sys/fs/bpf", ownership_token=literal,
        )
        assert ("--ownership-token %s" % shlex.quote(literal)) in fragment


def test_render_harness_flags_refuse_template_substitution():
    for bad in (
        "xdp-$(touch /tmp/pwned)",
        "xdp-${tag}",
        "xdp-$$",
        "xdp-$tag-`id`",
        "xdp-$",
    ):
        try:
            tool_admission.render_harness_flags(
                _direct_pins(), pin_path="$pin",
                owned_root="/sys/fs/bpf", ownership_token=bad,
            )
        except tool_admission.ToolAdmissionError:
            continue
        raise AssertionError(
            "substitution syntax admitted: %r" % bad
        )


def test_render_prologue_propagates_granted_lease():
    saved = os.environ.get("MOJOBPF_TARGET_LEASE")
    try:
        os.environ["MOJOBPF_TARGET_LEASE"] = "1"
        prologue = tool_admission.render_prologue(_direct_pins())
    finally:
        if saved is None:
            os.environ.pop("MOJOBPF_TARGET_LEASE", None)
        else:
            os.environ["MOJOBPF_TARGET_LEASE"] = saved
    assert "export MOJOBPF_TARGET_LEASE=1" in prologue.splitlines(), (
        prologue
    )


def test_render_prologue_never_synthesizes_lease():
    for value in (None, "0", "", "yes"):
        saved = os.environ.get("MOJOBPF_TARGET_LEASE")
        try:
            if value is None:
                os.environ.pop("MOJOBPF_TARGET_LEASE", None)
            else:
                os.environ["MOJOBPF_TARGET_LEASE"] = value
            prologue = tool_admission.render_prologue(_direct_pins())
        finally:
            if saved is None:
                os.environ.pop("MOJOBPF_TARGET_LEASE", None)
            else:
                os.environ["MOJOBPF_TARGET_LEASE"] = saved
        assert "MOJOBPF_TARGET_LEASE" not in prologue, (value, prologue)


def test_render_prologue_carries_no_filesystem_setup():
    # Host-side controls execute the admission prologue
    # directly: it must never attempt mounts. Filesystem
    # setup lives in render_guest_mount, used only by
    # guest-script call sites.
    prologue = tool_admission.render_prologue(_direct_pins())
    assert "mount" not in prologue, prologue
    assert "mkdir" not in prologue, prologue
    assert "/sys/fs/bpf" not in prologue, prologue


def _run_mount_fragment(stubs):
    workdir = tempfile.mkdtemp(prefix="guest-mount-")
    try:
        for name, body in stubs.items():
            path = os.path.join(workdir, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(body)
            os.chmod(path, 0o755)
        script_path = os.path.join(workdir, "mount.sh")
        with open(script_path, "w", encoding="utf-8") as handle:
            handle.write("set -u\n" + tool_admission.render_guest_mount() + "\n")
        run = subprocess.run(
            ["/bin/sh", script_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            env={"PATH": workdir + os.pathsep + "/usr/bin:/bin"},
        )
        return run, workdir
    except Exception:
        shutil.rmtree(workdir, ignore_errors=True)
        raise


def _write_mount_stubs(workdir, stubs):
    for name, body in stubs.items():
        path = os.path.join(workdir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.chmod(path, 0o755)
    script_path = os.path.join(workdir, "mount.sh")
    with open(script_path, "w", encoding="utf-8") as handle:
        handle.write("set -u\n" + tool_admission.render_guest_mount() + "\n")
    return subprocess.run(
        ["/bin/sh", script_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
        env={"PATH": workdir + os.pathsep + "/usr/bin:/bin"},
    )


def test_render_guest_mount_skips_mounted_bpffs():
    workdir = tempfile.mkdtemp(prefix="guest-mount-skip-")
    try:
        mount_marker = os.path.join(workdir, "mount-called")
        mkdir_marker = os.path.join(workdir, "mkdir-called")
        run = _write_mount_stubs(workdir, {
            "stat": '#!/bin/sh\necho bpf_fs\n',
            "mount": '#!/bin/sh\ntouch "%s"\n' % mount_marker,
            "mkdir": '#!/bin/sh\ntouch "%s"\n' % mkdir_marker,
        })
        assert run.returncode == 0, (run.returncode, run.stdout)
        assert not os.path.exists(mount_marker), run.stdout
        assert not os.path.exists(mkdir_marker), run.stdout
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def test_render_guest_mount_mounts_and_verifies():
    workdir = tempfile.mkdtemp(prefix="guest-mount-ok-")
    try:
        mounted = os.path.join(workdir, "mounted")
        mount_args = os.path.join(workdir, "mount-args")
        mkdir_marker = os.path.join(workdir, "mkdir-called")
        run = _write_mount_stubs(workdir, {
            # Mounted state exists only once the mount stub
            # runs: removing the production mount command
            # fails this control at the verify step.
            "stat": (
                '#!/bin/sh\n'
                'if [ -f "%s" ]; then echo bpf_fs; else '
                'echo tmpfs; fi\n' % mounted
            ),
            "mount": (
                '#!/bin/sh\necho "$@" >> "%s"\ntouch "%s"\n'
                % (mount_args, mounted)
            ),
            "mkdir": '#!/bin/sh\ntouch "%s"\n' % mkdir_marker,
        })
        assert run.returncode == 0, (run.returncode, run.stdout)
        with open(mount_args, encoding="utf-8") as handle:
            calls = handle.read().splitlines()
        assert calls == ["-t bpf bpf /sys/fs/bpf"], calls
        assert os.path.exists(mkdir_marker), run.stdout
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def test_render_guest_mount_refuses_failed_mount():
    run, workdir = _run_mount_fragment({
        "stat": '#!/bin/sh\necho tmpfs\n',
        "mount": '#!/bin/sh\nexit 1\n',
        "mkdir": '#!/bin/sh\nexit 0\n',
    })
    try:
        assert run.returncode != 0, (run.returncode, run.stdout)
        assert "BPFFS-MOUNT-FAILED" in run.stdout, (
            run.returncode, run.stdout,
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _write_mount_stubs_at(workdir, stubs, mountpoint):
    for name, body in stubs.items():
        path = os.path.join(workdir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.chmod(path, 0o755)
    script_path = os.path.join(workdir, "mount.sh")
    with open(script_path, "w", encoding="utf-8") as handle:
        handle.write(
            "set -u\n"
            + tool_admission.render_guest_mount(mountpoint)
            + "\n"
        )
    return subprocess.run(
        ["/bin/sh", script_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
        env={"PATH": workdir + os.pathsep + "/usr/bin:/bin"},
    )


def test_render_guest_mount_refuses_failed_inspection():
    workdir = tempfile.mkdtemp(prefix="guest-mount-statfail-")
    try:
        present = os.path.join(workdir, "bpf-present")
        os.mkdir(present)
        mount_marker = os.path.join(workdir, "mount-called")
        run = _write_mount_stubs_at(workdir, {
            "stat": '#!/bin/sh\nexit 1\n',
            "mount": '#!/bin/sh\ntouch "%s"\n' % mount_marker,
            "mkdir": '#!/bin/sh\nexit 0\n',
        }, present)
        assert run.returncode != 0, (run.returncode, run.stdout)
        assert not os.path.exists(mount_marker), run.stdout
        assert "BPFFS-STAT-FAILED" in run.stdout, (
            run.returncode, run.stdout,
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def test_render_guest_mount_missing_path_mounts_then_refuses():
    workdir = tempfile.mkdtemp(prefix="guest-mount-statmiss-")
    try:
        missing = os.path.join(workdir, "bpf-missing")
        mount_marker = os.path.join(workdir, "mount-called")
        mount_args = os.path.join(workdir, "mount-args")
        run = _write_mount_stubs_at(workdir, {
            "stat": '#!/bin/sh\nexit 1\n',
            "mount": (
                '#!/bin/sh\necho "$@" >> "%s"\ntouch "%s"\n'
                % (mount_args, mount_marker)
            ),
            "mkdir": '#!/bin/sh\nexit 0\n',
        }, missing)
        # Nothing exists to overmount, so the attempt
        # proceeds; the unverifiable result still refuses.
        assert run.returncode != 0, (run.returncode, run.stdout)
        assert os.path.exists(mount_marker), run.stdout
        assert "BPFFS-NOT-MOUNTED" in run.stdout, (
            run.returncode, run.stdout,
        )
        with open(mount_args, encoding="utf-8") as handle:
            calls = handle.read().splitlines()
        assert calls == [
            "-t bpf bpf %s" % missing,
        ], calls
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def test_render_harness_flags_refuse_trailing_backslash():
    # A trailing backslash would escape the closing double
    # quote and corrupt every following guest argument.
    try:
        tool_admission.render_harness_flags(
            _direct_pins(), pin_path="$pin",
            owned_root="/sys/fs/bpf", ownership_token="xdp-$tag\\",
        )
    except tool_admission.ToolAdmissionError as exc:
        assert "trailing backslash" in str(exc), exc
    else:
        raise AssertionError("trailing backslash admitted")


def test_render_prologue_uses_absolute_checker_paths():
    # The guest script pins no PATH: bare sha256sum/realpath
    # would trust unauthenticated checker bytes.
    prologue = tool_admission.render_prologue(_launcher_pins())
    assert "/usr/bin/sha256sum -c -" in prologue, prologue
    assert "$(/usr/bin/realpath " in prologue, prologue
    assert "| sha256sum" not in prologue, prologue
    assert '"$(realpath ' not in prologue, prologue


def _write_tool(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("#!/bin/sh\n" + text + "\n")
    os.chmod(path, 0o755)


def _sha256(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _reviewed_launcher(tmp_path, monkeypatch, **changes):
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
        **changes,
    }
    pins = tmp_path / "pins.json"
    pins.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setenv(tool_admission.BPFTOOL_PINS_ENV, str(pins))
    return {"PATH": "%s:/usr/bin:/bin" % tmp_path, "HOME": str(tmp_path)}


def _refusal(env):
    try:
        tool_admission.stage_tool_pins(env)
    except tool_admission.ToolAdmissionError as exc:
        return str(exc)
    raise AssertionError("staging admitted an unreviewed bpftool")


def test_stage_refuses_unreviewed_tools_before_they_run(
    tmp_path, monkeypatch
):
    env = _reviewed_launcher(tmp_path, monkeypatch, status="draft")
    assert "'draft'" in _refusal(env)
    monkeypatch.delenv(tool_admission.BPFTOOL_PINS_ENV)
    assert "reviewed pins" in _refusal(env)
    monkeypatch.setenv(
        tool_admission.BPFTOOL_PINS_ENV, str(tmp_path / "pins.json")
    )
    document = json.loads((tmp_path / "pins.json").read_text())
    document["status"] = "reviewed"
    (tmp_path / "pins.json").write_text(json.dumps(document))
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


def test_stage_missing_path_is_tool_missing_admission():
    assert issubclass(
        tool_admission.ToolMissingError,
        tool_admission.ToolAdmissionError,
    )
    workdir = tempfile.mkdtemp(prefix="tool-admission-missing-")
    saved = os.environ.get(tool_admission.BPFTOOL_PINS_ENV)
    try:
        document = {
            "bpftool": {
                "exec_sha256": None,
                "sha256": "1" * 64,
                "version": "bpftool v7.6.0",
            },
            "generated_by": "host fixture (independent record)",
            "schema_version": 1,
            "status": "reviewed",
        }
        pins_path = os.path.join(workdir, "pins.json")
        with open(pins_path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        os.environ[tool_admission.BPFTOOL_PINS_ENV] = pins_path
        emptydir = os.path.join(workdir, "empty-path")
        os.mkdir(emptydir)
        try:
            tool_admission.stage_tool_pins({"PATH": emptydir})
        except tool_admission.ToolMissingError as exc:
            assert "staging PATH" in str(exc), exc
        else:
            raise AssertionError("missing bpftool admitted")
        try:
            tool_admission.stage_tool_pins({})
        except tool_admission.ToolMissingError as exc:
            assert "no PATH" in str(exc), exc
        else:
            raise AssertionError("PATH-less staging admitted")
    finally:
        if saved is None:
            os.environ.pop(tool_admission.BPFTOOL_PINS_ENV, None)
        else:
            os.environ[tool_admission.BPFTOOL_PINS_ENV] = saved
        shutil.rmtree(workdir, ignore_errors=True)
