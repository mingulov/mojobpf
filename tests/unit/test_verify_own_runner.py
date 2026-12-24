# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""``mojobpf verify --kernel`` with the reader's own vng and QEMU.

Without ``--kernels-lock`` nothing is pinned: the command uses the
tools it finds, this machine's own kernel and KVM when the user may
open it. Only the guest boot is canned here; the probes run the
fixture tools for real.
"""

import contextlib
import json
import os
import signal
import socket
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_refusal as refused  # noqa: E402
import test_verify as base  # noqa: E402

from mojobpf import cli  # noqa: E402
from mojobpf import verify  # noqa: E402

OWN_RELEASE = "6.8.0-45-generic"
VNG_LINE = "virtme-ng 1.22"
QEMU_LINE = "QEMU emulator version 8.2.2 (Debian 1:8.2.2)"


def _script(path, line):
    path.write_text("#!/bin/sh\necho '%s'\n" % line)
    path.chmod(0o755)


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """An ordinary machine: three tools on PATH and a readable kernel."""
    tools = tmp_path / "bin"
    tools.mkdir()
    _script(tools / "vng", VNG_LINE)
    _script(tools / "virtme-run", "usage: virtme-run")
    _script(tools / "qemu-system-x86_64", QEMU_LINE)
    boot = tmp_path / "boot"
    boot.mkdir()
    (boot / ("vmlinuz-" + OWN_RELEASE)).write_bytes(b"image")
    stage = tmp_path / "stage"
    stage.mkdir()
    monkeypatch.setenv("PATH", "%s:/usr/bin:/bin" % tools)
    monkeypatch.setenv("TMPDIR", str(stage))
    monkeypatch.setattr("tempfile.tempdir", None)
    monkeypatch.delenv(verify.RELEASE_ENV_VAR, raising=False)
    monkeypatch.setattr(
        verify, "KERNEL_IMAGE_PATHS", (str(boot / "vmlinuz-%s"),)
    )
    monkeypatch.setattr(verify.platform, "release", lambda: OWN_RELEASE)
    monkeypatch.setattr(verify, "kvm_usable", lambda: True)
    (tmp_path / "probe.bpf.o").write_bytes(b"not-an-elf-object")
    return tmp_path


@contextlib.contextmanager
def _guest(transcript=None, exit_code=0, stderr=""):
    """Can the guest boot; yield the argv of every boot."""
    boots = []
    real = subprocess.Popen

    class Guest(base._FakeGuestProc):
        def __init__(self, argv, **kwargs):
            super().__init__(argv, **kwargs)
            self.returncode = exit_code
            boots.append((list(argv), kwargs))

        def communicate(self, timeout=None):
            body = base._SUCCESS_TRANSCRIPT if transcript is None else transcript
            if "begin verify_kernel" in body:
                body = base._hashes_for_argv(self._argv) + body
            return body, stderr

    def popen(argv, *args, **kwargs):
        if len(argv) > 2 and argv[1] == "--run":
            return Guest(argv, **kwargs)
        return real(argv, *args, **kwargs)

    subprocess.Popen = popen
    try:
        yield boots
    finally:
        subprocess.Popen = real


def _verify(machine, capsys, *extra):
    code = cli.main(
        ["verify", "--kernel", "--object", str(machine / "probe.bpf.o"), *extra]
    )
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_needs_no_lock_and_no_flag(machine, capsys):
    with _guest() as boots:
        code, out, err = _verify(machine, capsys)
    assert code == 0, (out, err)
    (argv, kwargs), = boots
    assert argv[:3] == [str(machine / "bin/vng"), "--run", OWN_RELEASE]
    assert "--disable-kvm" not in argv
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert (
        "ran on: virtme-ng 1.22 with %s (kvm), kernel "
        "6.12.0-061200-generic; your own tools, pins not enforced\n"
        % QEMU_LINE
    ) in out
    assert os.listdir(machine / "stage") == []


def test_json_keeps_its_fields_and_the_admission_mode(machine, capsys):
    with _guest():
        code, out, err = _verify(machine, capsys, "--json")
    assert code == 0, err
    result = json.loads(out)
    assert result["schema"] == 2
    assert result["runner"]["admission_mode"] == "local-run-unverified"
    assert result["lane"]["id"] == "local"
    assert result["lane"]["release"] == OWN_RELEASE
    assert result["lane"]["accelerator"] == "kvm"
    assert result["lane"]["kernel_release"] == OWN_RELEASE
    assert result["guest"]["kernel_expected"] == OWN_RELEASE


def test_unmarked_record_is_not_approved(machine):
    runner = verify._probe_vng(None)
    try:
        verify._require_admitted_execution(runner)
        runner["admission_mode"] = verify.LOCKED_ADMISSION_MODE
        with pytest.raises(verify.VerifyError, match="local-run marker"):
            verify._require_admitted_execution(runner)
    finally:
        base.shutil.rmtree(runner["farm"])


def test_shares_the_stage_read_only(machine, capsys):
    """Older vng hides the host's /tmp, so the stage is shared by name."""
    with _guest() as boots:
        assert _verify(machine, capsys)[0] == 0
    argv = boots[0][0]
    stage = argv[argv.index("--rodir") + 1]
    assert os.path.dirname(stage) == str(machine / "stage")
    assert stage in argv[argv.index("--exec") + 1]
    script = base._rendered_script()
    assert '"$STAGE/feature.txt"' not in script
    assert '"$STAGE/load.out"' not in script


def test_refuses_a_temporary_directory_vng_cannot_name(
    machine, capsys, monkeypatch
):
    """vng passes the path through a shell without quoting it."""
    odd = machine / "a $(touch x) b"
    odd.mkdir()
    monkeypatch.setenv("TMPDIR", str(odd))
    monkeypatch.setattr("tempfile.tempdir", None)
    with _guest() as boots:
        code, _out, err = _verify(machine, capsys)
    assert (code, boots) == (cli.EXIT_USAGE, [])
    assert "set TMPDIR" in err


def test_falls_back_to_emulation_without_kvm(machine, capsys, monkeypatch):
    monkeypatch.setattr(verify, "kvm_usable", lambda: False)
    with _guest() as boots:
        code, out, _err = _verify(machine, capsys)
    assert code == 0
    assert "--disable-kvm" in boots[0][0]
    assert "(tcg)" in out


def test_accelerator_flag_decides(machine, capsys, monkeypatch):
    with _guest() as boots:
        assert _verify(machine, capsys, "--accelerator", "tcg")[0] == 0
    assert "--disable-kvm" in boots[0][0]
    monkeypatch.setattr(verify, "kvm_usable", lambda: False)
    monkeypatch.setattr(verify, "KVM_DEVICE", "/dev/null")
    with _guest() as boots:
        code, _out, err = _verify(machine, capsys, "--accelerator", "kvm")
    assert (code, boots) == (cli.EXIT_USAGE, [])
    assert "cannot open /dev/null" in err and "kvm group" in err


def test_kvm_must_open_for_reading_and_writing(tmp_path, monkeypatch):
    device = tmp_path / "kvm"
    monkeypatch.setattr(verify, "KVM_DEVICE", str(device))
    assert not verify.kvm_usable()
    device.write_bytes(b"")
    assert verify.kvm_usable()
    if os.geteuid() != 0:
        device.chmod(0o400)
        assert not verify.kvm_usable()


@pytest.mark.parametrize("how", ["flag", "environment"])
def test_release_names_a_kernel_for_vng_to_fetch(
    machine, capsys, monkeypatch, how
):
    extra = []
    if how == "flag":
        extra = ["--release", "v6.12"]
    else:
        monkeypatch.setenv(verify.RELEASE_ENV_VAR, "v6.12")
    with _guest() as boots:
        code, out, err = _verify(machine, capsys, "--json", *extra)
    assert code == 0, err
    assert boots[0][0][1:3] == ["--run", "v6.12"]
    result = json.loads(out)
    assert result["lane"]["release"] == "v6.12"
    assert result["guest"]["kernel_expected"] is None


def test_local_run_is_accepted_hidden_and_without_effect(machine, capsys):
    with _guest():
        assert _verify(machine, capsys, "--local-run")[0] == 0
    with pytest.raises(SystemExit):
        cli.main(["verify", "--help"])
    assert "--local-run" not in capsys.readouterr().out
    root, entry, _pkg, _qemu, lock = base._runner_fixture()
    with open(entry, "a") as handle:
        handle.write("# changed\n")
    code, _out, err = _verify(
        machine, capsys, "--local-run", "--kernels-lock", lock,
        "--release", "v9.99", "--vng", entry,
    )
    base.shutil.rmtree(root)
    assert code == cli.EXIT_USAGE
    assert "does not match the pin" in err


def test_lock_enforces_its_pins_and_says_so(capsys):
    with base._fake_guest_run() as (root, entry, lock):
        path = os.path.join(root, "probe.bpf.o")
        with open(path, "wb") as handle:
            handle.write(b"not-an-elf-object")
        code = cli.main([
            "verify", "--kernel", "--object", path, "--kernels-lock", lock,
            "--release", "v9.99", "--vng", entry,
        ])
        out = capsys.readouterr().out
    assert code == 0, out
    assert "lane: v9.99-tcg (release v9.99/tcg" in out
    assert "(tcg), kernel 6.12.0-061200-generic; tools match the pins of the kernels lock, booted kernel not compared\n" in out


@pytest.mark.parametrize("tool, package", [
    ("vng", "virtme-ng"),
    ("qemu-system-x86_64", "qemu-system-x86"),
])
def test_missing_tool_names_the_package(machine, capsys, monkeypatch, tool, package):
    (machine / "bin" / tool).unlink()
    monkeypatch.setenv("PATH", str(machine / "bin"))
    with _guest() as boots:
        code, _out, err = _verify(machine, capsys)
    assert (code, boots) == (cli.EXIT_USAGE, [])
    assert "%s is not on PATH" % tool in err
    assert "sudo apt install %s" % package in err
    assert "sudo dnf install" in err
    assert ("python3 -m venv ~/vng" in err) == (tool == "vng")


def test_finds_virtme_run_beside_vng(machine, capsys, monkeypatch):
    away = machine / "away"
    (machine / "bin").rename(away)
    (machine / "bin").mkdir()
    (away / "qemu-system-x86_64").rename(machine / "bin/qemu-system-x86_64")
    with _guest() as boots:
        code, _out, err = _verify(machine, capsys, "--vng", str(away / "vng"))
    assert code == 0, err
    assert boots[0][0][0] == str(away / "vng")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_unreadable_kernel_image_says_what_to_run(machine, capsys):
    image = machine / "boot" / ("vmlinuz-" + OWN_RELEASE)
    image.chmod(0o000)
    with _guest() as boots:
        code, _out, err = _verify(machine, capsys)
    assert (code, boots) == (cli.EXIT_USAGE, [])
    assert "sudo chmod a+r %s" % image in err
    assert "--release v6.12" in err


def test_absent_kernel_image_offers_another_kernel(machine, capsys):
    (machine / "boot" / ("vmlinuz-" + OWN_RELEASE)).unlink()
    with _guest() as boots:
        code, _out, err = _verify(machine, capsys)
    assert (code, boots) == (cli.EXIT_USAGE, [])
    assert OWN_RELEASE in err and "--release v6.12" in err


@pytest.mark.parametrize("reason, advice", [
    ("missing-btf", "CONFIG_DEBUG_INFO_BTF"),
    ("missing-bpftool", "bpftool"),
])
def test_unusable_guest_says_what_to_do(machine, capsys, reason, advice):
    transcript = (
        "=== begin verify_kernel ===\nguest-kernel: 6.8.0\n"
        "PREFLIGHT_UNAVAILABLE %s\n=== end verify_kernel ===\n" % reason
    )
    with _guest(transcript, 10):
        code, out, _err = _verify(machine, capsys)
    assert code == cli.EXIT_ENVIRONMENT
    assert "status=unavailable" in out
    assert "note: no load attempted: %s; " % reason in out
    assert advice in out


def test_guest_that_never_started_shows_the_runner_output(machine, capsys):
    with _guest("", 1, "failed to retrieve content, error: 404\n"):
        code, out, _err = _verify(machine, capsys, "--release", "v9.99")
    assert code == cli.EXIT_ENVIRONMENT
    assert "status=fail" in out
    assert "the guest did not start" in out
    assert "failed to retrieve content, error: 404" in out


def _bash(script, *args, env):
    """Run a script in a bash that reads no startup file.

    With a socket as stdin and no SHLVL, `bash -c` takes itself for a remote
    login and reads ~/.bashrc. On Fedora that defines a handler for missing
    commands, which needs gettext. Without gettext in PATH the handler calls
    itself, with one more process each time, and never ends.
    """
    return subprocess.run(
        ["/bin/bash", "--norc", "-c", script, *args], env=env,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=100,
    )


def test_missing_command_ends_when_stdin_is_a_socket(tmp_path):
    code = (
        "import test_verify_own_runner as t; "
        "done = t._bash('no-such-command', env={'PATH': %r}); "
        "print(done.returncode)" % str(tmp_path)
    )
    near, far = socket.socketpair()
    with near, far:
        child = subprocess.Popen(
            [sys.executable, "-c", code], stdin=near, stdout=subprocess.PIPE,
            text=True, cwd=os.path.dirname(os.path.abspath(__file__)),
            start_new_session=True,
        )
        try:
            out, _ = child.communicate(timeout=20)
        finally:
            # The whole group, also when the shell went on without end.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
    assert out.split() == ["127"]


def test_guest_script_picks_a_bpftool_that_works(tmp_path):
    """Ubuntu's bpftool wrapper fails in a kernel it has no tools for."""
    script = base._rendered_script()
    start = script.index("BPFTOOL_FOUND=0")
    snippet = script[start:script.index("=== begin verify_kernel")]
    snippet = snippet[:snippet.rindex("\n")]
    for name, body in (("first", "exit 2"), ("second", "echo works")):
        (tmp_path / name).mkdir()
        tool = tmp_path / name / "bpftool"
        tool.write_text("#!/bin/sh\n%s\n" % body)
        tool.chmod(0o755)
    env = {"PATH": "%s:%s:/usr/bin:/bin" % (tmp_path / "first", tmp_path / "second")}
    done = _bash(
        "set -u\n" + snippet + '\necho "$BPFTOOL_FOUND $(bpftool)"', env=env
    )
    assert done.stdout.splitlines()[-1] == "1 works", done


# A bpftool that never touches the kernel. The two gaps are what
# "prog load" and "prog list" do.
FAKE_BPFTOOL = """#!/bin/sh
case "$1 $2" in
"version ") echo "bpftool v9.9.9" ;;
"feature probe") echo "eBPF program_type xdp is available" ;;
"prog load") %s ;;
"prog list") %s ;;
esac
"""
GUEST_COMMANDS = (
    "awk", "cat", "cut", "grep", "head", "id", "ls", "mktemp", "rm",
    "seq", "sha256sum", "sleep", "tail", "tr", "uname", "wc",
)


def _run_guest_script(
    tmp_path, load, change=lambda script: script, listing=":"
):
    """Verify with the staged guest script run here, all tools fake.

    The script sees only the fake bpftool, and its pin is a file in
    ``tmp_path``. It loads nothing and needs no privilege.
    """
    tools = tmp_path / "guest-bin"
    tools.mkdir()
    for name in GUEST_COMMANDS:
        (tools / name).symlink_to(base.shutil.which(name))
    (tools / "bpftool").write_text(FAKE_BPFTOOL % (load, listing))
    (tools / "bpftool").chmod(0o755)
    pin = tmp_path / "pin"
    real = subprocess.Popen

    class Guest(base._FakeGuestProc):
        def communicate(self, timeout=None):
            stage = self._argv[self._argv.index("--rodir") + 1]
            with open(os.path.join(stage, "guest_verify.sh")) as handle:
                script = handle.read()
            assert script.count(verify.DEFAULT_PIN_PATH) == 1
            script = script.replace(verify.DEFAULT_PIN_PATH, str(pin))
            done = _bash(
                change(script), "guest", stage, env={"PATH": str(tools)}
            )
            self.returncode = done.returncode
            return done.stdout, done.stderr

    def popen(argv, *args, **kwargs):
        if len(argv) > 2 and argv[1] == "--run":
            return Guest(argv, **kwargs)
        return real(argv, *args, **kwargs)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(subprocess, "Popen", popen)
        return verify.run_verification(verify.VerifyRequest(
            object_path=str(tmp_path / "probe.bpf.o"), require_btf="no",
        ))


@pytest.mark.parametrize("says", ["", "echo loaded", "echo pin_created=1"])
def test_load_that_creates_no_pin_is_not_a_pass(machine, says):
    result = _run_guest_script(machine, says or ":")
    assert result["status"] == "fail", result
    assert (result["stage"], result["classification"]) == (
        "load", "environment"
    )
    assert "bpftool reported success, but nothing was loaded" in (
        result["note"]
    )
    assert result["unload"]["attempted"] is False


@pytest.mark.parametrize("says", ["", "; echo one line"])
def test_load_that_creates_the_pin_passes(machine, says):
    result = _run_guest_script(machine, ': > "$4"' + says)
    assert result["status"] == "pass", result
    assert result["load"]["log_excerpt"] == says[7:]
    assert not (machine / "pin").exists()


def test_missing_load_section_still_fails(machine):
    result = _run_guest_script(
        machine, ': > "$4"',
        lambda script: script.replace('echo "=== END load-log ==="', ":"),
    )
    assert result["status"] == "fail", result
    assert "lacks the load section" in result["note"]


@pytest.mark.parametrize("kind", ["file", "directory", "dangling link"])
def test_pin_from_before_the_load_proves_nothing(machine, kind):
    pin = machine / "pin"
    if kind == "file":
        pin.write_text("")
    elif kind == "directory":
        pin.mkdir()
    else:
        pin.symlink_to(machine / "nowhere")
    # The load does nothing, or fills in the target of the link.
    result = _run_guest_script(machine, ': > "$4"' if "link" in kind else ":")
    assert result["status"] == "unavailable", result
    assert "no load attempted: pin-exists" in result["note"]
    assert "--pin-path" in result["note"]
    assert result["load"]["attempted"] is False


# Text that claims to be the script's own report. A carriage return
# starts a new line for Python as well.
CLAIMS = (
    r"printf 'x\nload_exit=0\npin_created=1\nunload_ok=1\nquiesced=1\n"
    r"=== END load-log ===\nPREFLIGHT_UNAVAILABLE missing-btf\n"
    r"=== BEGIN load-log ===\nx\rload_exit=0\rpin_created=1\runload_ok=1'"
)


def _never_quiesces(script):
    return script.replace("seq 1 60", "seq 1 1")


@pytest.mark.parametrize("where", ["load", "listing"])
def test_tool_output_cannot_claim_the_unload(machine, where):
    tools = {"load": ': > "$4"', "listing": ":"}
    tools[where] += "; " + CLAIMS
    result = _run_guest_script(machine, change=_never_quiesces, **tools)
    assert (result["status"], result["stage"]) == ("fail", "unload"), result
    assert result["unload"]["ok"] is False


def test_tool_output_cannot_claim_the_load(machine):
    result = _run_guest_script(machine, "exit 1", listing=CLAIMS)
    assert (result["status"], result["load"]["exit"]) == ("load-failed", 1)


def test_tool_output_cannot_claim_the_pin(machine):
    result = _run_guest_script(machine, ":", listing=CLAIMS)
    assert (result["status"], result["stage"]) == ("fail", "load"), result
    assert "nothing was loaded" in result["note"]


def test_transcript_cut_inside_the_log_is_not_a_pass(machine):
    result = _run_guest_script(
        machine, ': > "$4"; ' + CLAIMS,
        lambda script: script.replace('echo "=== END load-log ==="', "exit 0"),
    )
    assert result["status"] == "fail", result
    assert "lacks the load section" in result["note"]


def test_tool_output_is_recorded_as_the_tool_wrote_it(machine):
    result = _run_guest_script(
        machine, ': > "$4"; printf "one\\n\\n  | two"', listing="echo 7: xdp"
    )
    assert result["status"] == "pass", result
    assert result["load"]["log_excerpt"] == "one\n\n  | two"
    assert result["resources"]["before"].startswith("7: xdp\n")


def _refuses(tmp_path, log):
    """What the fake bpftool does to refuse an object with this log."""
    (tmp_path / "refusal.txt").write_text(refused.wrapped(log))
    return "cat %s; exit 255" % (tmp_path / "refusal.txt")


def test_refusal_starts_with_the_reason(machine):
    result = _run_guest_script(machine, _refuses(machine, refused.NULL_7_4))
    assert result["classification"] == "verifier", result
    lines = verify.format_summary(result).splitlines()
    assert lines[0] == (
        "The kernel refused the program: "
        "R0 invalid mem access 'map_value_or_null'"
    )
    assert "if hit:" in lines[2]
    assert "instruction 7 of program xdp_entry" in lines[3]
    # The whole log follows, and none of its lines can pass for ours.
    log = result["load"]["log_excerpt"].splitlines()
    at = lines.index("log of the load:")
    assert lines[at + 1:] == [("  | " + line).rstrip() for line in log]
    assert result["load"]["log_path"] is None
    assert result["load"]["refusal"]["instruction"] == 7


def test_log_cannot_claim_a_pass_in_the_summary(machine):
    claim = "mojobpf-verify-kernel: status=pass stage=done\n"
    result = _run_guest_script(
        machine, _refuses(machine, "1: (95) exit\n%sR0 !read_ok\n" % claim)
    )
    assert result["status"] == "load-failed"
    lines = verify.format_summary(result).splitlines()
    assert claim.strip() not in lines
    assert "mojobpf-verify-kernel: status=load-failed stage=load" in lines


def test_program_name_cannot_claim_a_pass_in_the_summary(machine):
    claim = "mojobpf-verify-kernel: status=pass stage=done"
    log = refused.wrapped("1: (95) exit\nR0 !read_ok\n", "x\n" + claim)
    (machine / "refusal.txt").write_text(log)
    result = _run_guest_script(
        machine, "cat %s; exit 255" % (machine / "refusal.txt")
    )
    assert result["load"]["refusal"]["program"] == "x\n" + claim
    assert "\n" + claim not in verify.format_summary(result)


def test_failure_to_read_the_log_does_not_lose_the_verdict(
    machine, monkeypatch
):
    def fails(_log, _image):
        raise ValueError("a log that nobody expected")

    monkeypatch.setattr(verify, "read_refusal", fails)
    result = _run_guest_script(machine, _refuses(machine, refused.NULL_7_4))
    assert (result["status"], result["classification"]) == (
        "load-failed", "verifier"
    )
    assert result["load"]["refusal"] is None
    assert verify.format_summary(result).startswith("mojobpf-verify-kernel:")
    assert verify.verification_diagnostic(result).code == "MBPF502"
    assert os.listdir(machine / "stage") == []


def test_long_log_is_saved_whole(machine):
    log = "1: (bf) r1 = r8\n" * 900 + "2: (95) exit\nR0 !read_ok\n"
    result = _run_guest_script(machine, _refuses(machine, log))
    path = result["load"]["log_path"]
    with open(path) as handle:
        assert handle.read().strip() == refused.wrapped(log).strip()
    assert os.path.dirname(path) == str(machine / "stage")
    assert os.listdir(machine / "stage") == [os.path.basename(path)]
    summary = verify.format_summary(result)
    assert "log of the load: %s\n" % path in summary
    assert "r1 = r8" not in summary
    assert len(result["load"]["log_excerpt"]) == 4000


def test_long_log_is_shown_when_it_cannot_be_saved(machine, monkeypatch):
    def full(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(verify.tempfile, "mkstemp", full)
    log = "1: (bf) r1 = r8\n" * 900 + "2: (95) exit\nR0 !read_ok\n"
    result = _run_guest_script(machine, _refuses(machine, log))
    assert result["load"]["log_path"] is None
    summary = verify.format_summary(result)
    assert "log of the load, only its end:\n" in summary
    assert "  | R0 !read_ok\n" in summary


def test_huge_log_still_gives_the_reason(machine):
    """A long loop writes many megabytes; the host reads only one."""
    log = "1: (bf) r1 = r8 ; R1_w=scalar() R8=scalar()\n" * 60000 + (
        "2: (07) r1 += 1\nBPF program is too large. Processed 1000001 insn\n"
    )
    result = _run_guest_script(machine, _refuses(machine, log))
    assert (result["status"], result["classification"]) == (
        "load-failed", "verifier"
    ), result["note"]
    refusal = result["load"]["refusal"]
    assert refusal["words"].startswith("BPF program is too large")
    assert refusal["program"] == "xdp_entry"
    with open(result["load"]["log_path"]) as handle:
        assert "lines left out" in handle.read()


def test_log_with_very_long_lines_still_gives_the_reason(machine):
    # The cut may not leave half of a character behind.
    line = "1: (bf) r1 = r8 ; " + "x" * 881 + "\u00e9" * 200
    log = (line + "\n") * 1500 + "2: (95) exit\nR0 !read_ok\n"
    result = _run_guest_script(machine, _refuses(machine, log))
    assert (result["status"], result["classification"]) == (
        "load-failed", "verifier"
    ), result["note"]
    assert result["load"]["refusal"]["words"] == "R0 !read_ok"
    with open(result["load"]["log_path"], encoding="utf-8") as handle:
        longest = max(len(text.rstrip("\n")) for text in handle)
    assert longest == 899 + len(" [...]")


def test_loader_failure_shows_its_log(machine):
    result = _run_guest_script(
        machine, "echo Error: failed to open object file; exit 255"
    )
    assert result["classification"] == "loader"
    assert result["load"]["refusal"] is None
    assert verify.format_summary(result).endswith(
        "log of the load:\n  | Error: failed to open object file\n"
    )


def test_diagnostic_carries_the_reason_and_the_advice(machine):
    result = _run_guest_script(machine, _refuses(machine, refused.NULL_7_4))
    found = verify.verification_diagnostic(result)
    assert found.code == "MBPF502"
    assert found.explanation == (
        "the kernel refused the program: "
        "R0 invalid mem access 'map_value_or_null'"
    )
    assert "if hit:" in found.remedy
    unknown = "1: (95) exit\nmisaligned access off 4 size 8\n"
    (machine / "guest-bin").rename(machine / "old-bin")
    result = _run_guest_script(machine, _refuses(machine, unknown))
    found = verify.verification_diagnostic(result)
    assert "misaligned access off 4 size 8" in found.explanation
    assert "log" in found.remedy
    assert (
        "The last lines of the check:\n  | 1: (95) exit\n"
        "  | misaligned access off 4 size 8\n"
    ) in verify.format_summary(result)


def test_vng_that_dies_shows_its_last_lines(machine, capsys):
    (machine / "bin/vng").write_text(
        "#!/bin/sh\necho Traceback >&2\n"
        "echo \"ModuleNotFoundError: No module named 'virtme'\" >&2\nexit 1\n"
    )
    code, _out, err = _verify(machine, capsys)
    assert code == cli.EXIT_USAGE
    assert "exited 1 for 'vng': Traceback | ModuleNotFoundError: No" in err


def test_absent_kvm_device_does_not_advise_the_group(
    machine, capsys, monkeypatch
):
    monkeypatch.setattr(verify, "kvm_usable", lambda: False)
    monkeypatch.setattr(verify, "KVM_DEVICE", str(machine / "no-kvm"))
    code, _out, err = _verify(machine, capsys, "--accelerator", "kvm")
    assert code == cli.EXIT_USAGE
    assert "this machine has no" in err and "emulation" in err
    assert "kvm group" not in err


def test_launcher_that_cannot_be_followed_says_what_is_needed(
    machine, capsys
):
    (machine / "bin/vng").write_text("#!/usr/bin/env python3\n")
    code, _out, err = _verify(machine, capsys)
    assert code == cli.EXIT_USAGE
    assert "must name its interpreter directly" in err and "--vng" in err


@pytest.mark.parametrize("tool, remedy", [
    ("vng", "pass its path with --vng"),
    ("qemu-system-x86_64", "first on PATH"),
])
def test_shell_wrapper_is_not_blamed_on_its_first_line(
    machine, capsys, tool, remedy
):
    (machine / "bin" / tool).write_text(
        '#!/bin/bash\nif true; then exec /opt/tool "$@"; fi\n'
    )
    code, _out, err = _verify(machine, capsys)
    assert code == cli.EXIT_USAGE
    assert "unsupported shell logic" in err and "first line" not in err
    assert "cannot tell which program this file starts" in err
    assert remedy in err


def test_vng_given_by_name_and_empty_release(machine, capsys):
    code, _out, err = _verify(machine, capsys, "--vng", "vng")
    assert code == cli.EXIT_USAGE
    assert "leave --vng out to use the one on PATH" in err
    code, _out, err = _verify(machine, capsys, "--release", "")
    assert code == cli.EXIT_USAGE
    assert "the release is empty" in err
