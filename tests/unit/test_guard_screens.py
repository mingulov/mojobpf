# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""How the lane guard installs, propagates and screens fixtures."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests' / 'harness'))

from guard_lane import (  # noqa: E402,F401
    SELECTOR, _HELPER_PATH, _HELPER_TEMPS, _link_clone_stdlib, guarded, lanes,
)


def test_reinstall_resets_verdicts_and_trust(lanes, tmp_path):
    # A plant trusted under one install must refuse after a
    # reinstall that no longer samples it: neither the verdict
    # memo nor the python digest set may survive. Both spawns
    # share one explicit spawn PATH, so only the reinstall
    # distinguishes them.
    plantdir = tmp_path / 'plant-reinstall'
    plantdir.mkdir()
    planted = plantdir / 'python3'
    shutil.copy('/usr/bin/sed', planted)
    planted.chmod(0o755)
    code = (
        'import os,subprocess\n'
        f'plant = {str(planted)!r}\n'
        f'pdir = {str(plantdir)!r}\n'
        f'root = {str(tmp_path)!r}\n'
        'os.environ["PATH"] = pdir + os.pathsep + "/usr/bin" + os.pathsep + "/bin"\n'
        'g.install_guard(root + "/m2.jsonl", root)\n'
        'fixed = {"PATH": "/usr/bin" + os.pathsep + "/bin"}\n'
        'first = subprocess.run([plant, "-c", "pass"], env=fixed)\n'
        'print("FIRST-RC", first.returncode)\n'
        'os.environ["PATH"] = "/usr/bin" + os.pathsep + "/bin"\n'
        'g.install_guard(root + "/m3.jsonl", root)\n'
        'try: subprocess.run([plant, "-c", "pass"], env=fixed)\n'
        'except OSError: print("SECOND-REFUSED")\n'
    )
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'SECOND-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert (tmp_path / 'm3.jsonl').is_file()


def test_propagated_install_inherits_parent_trust(lanes, tmp_path):
    # A grandchild installs from the parent's baked trust, never
    # from its own (test-mutated) environment: a planted python3
    # on a mutated PATH refuses instead of joining the trust set.
    plantdir = tmp_path / 'plant-inherit'
    plantdir.mkdir()
    planted = plantdir / 'python3'
    shutil.copy('/usr/bin/sed', planted)
    planted.chmod(0o755)
    grandchild = (
        'import subprocess\n'
        'try: subprocess.run(["python3", "-c", "pass"])\n'
        'except OSError: print("GRANDCHILD-REFUSED")\n'
    )
    code = (
        'import os,subprocess,sys\n'
        f'pdir = {str(plantdir)!r}\n'
        'os.environ["PATH"] = pdir + os.pathsep + os.environ["PATH"]\n'
        f'subprocess.run([sys.executable, "-c", {grandchild!r}], check=True)\n'
    )
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'GRANDCHILD-REFUSED' in result.stdout


def test_scratch_roots_snapshot_at_install(lanes, tmp_path):
    # A TMPDIR set after install must not widen ownership: the
    # scratch roots are install-time trust, inherited downhill.
    # The probe must live OUTSIDE every install-time temp root,
    # so tmp_path (inside by construction) cannot host it. HOME
    # is the portable writable outside; the overlap guard below
    # skips when it is not. Mode 0o700 plus finally-cleanup
    # bounds the residue to a hard-killed run.
    probe = Path.home() / ('guard-tmpdir-probe-%d' % os.getpid())
    for temp in _HELPER_TEMPS.values():
        if str(probe).startswith(temp + os.sep):
            pytest.skip('probe directory overlaps the install temp dir')
    probe.mkdir(mode=0o700, exist_ok=True)
    try:
        result, marker = guarded(lanes, tmp_path,
            'import os,subprocess,tempfile\n'
            f'os.environ["TMPDIR"] = {str(probe)!r}\n'
            'tempfile.tempdir = None\n'
            'zone = tempfile.mkdtemp(prefix="evil-")\n'
            'script = os.path.join(zone, "helper.sh")\n'
            'open(script, "w").write("#!/bin/sh\\\\necho should-not-run\\\\n")\n'
            'os.chmod(script, 0o755)\n'
            'try: subprocess.run(["/bin/sh", script])\n'
            'except OSError: print("TMPDIR-REFUSED")\n')
    finally:
        shutil.rmtree(probe, ignore_errors=True)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'should-not-run' not in result.stdout


def test_tampered_runtime_copy_kills_grandchild(lanes, tmp_path):
    # The prelude verifies the published copy before loading it:
    # a neutered install-guard replacement dies 99 with journal
    # evidence instead of running the payload unguarded.
    payload = 'import subprocess\nsubprocess.run(["cc", "--version"])\nprint("PAYLOAD-RAN")\n'
    code = (
        'import subprocess,sys\n'
        'from pathlib import Path\n'
        f'runtime = Path({str(tmp_path / "guard-runtime.py")!r})\n'
        'text = runtime.read_text()\n'
        'text = text.replace("subprocess.Popen.__init__ = _guarded_init", "pass  # neutered")\n'
        'text = text.replace("sys.addaudithook(_audit_hook)", "pass  # neutered")\n'
        'assert "neutered" in text\n'
        'runtime.write_text(text)\n'
        f'proc = subprocess.run([sys.executable, "-c", {payload!r}])\n'
        'print("GC-RC", proc.returncode)\n'
    )
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'guard-install-failure' in marker.read_text()
    assert 'GC-RC 99' in result.stdout
    assert 'PAYLOAD-RAN' not in result.stdout


def test_awk_spliced_system_call_is_refused(lanes, tmp_path):
    # A backslash-newline between 'system' and its paren splices
    # before awk lexes (gawk executes it); the rule normalizes
    # splices before matching.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["awk", "BEGIN{system\\\\\\n(\\"id\\")}"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'command-pipe' in marker.read_text()


def test_guarded_child_install_ignores_test_path_mutation(lanes, tmp_path, monkeypatch):
    # A test-mutated PATH must not reach a later child's install
    # sample: the helper resets PATH to the import-time value.
    bindir = tmp_path / 'helperbin'
    bindir.mkdir()
    (bindir / 'python3').symlink_to(shutil.which('sed'))
    monkeypatch.setenv('PATH', str(bindir) + os.pathsep + os.environ['PATH'])
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\nsubprocess.run(["python3", "-c", "import sys; print(sys.version_info[0])"], check=True)')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert result.stdout.strip() == '3'
    assert not marker.exists()


SCREEN_POSITIVES = [
    ('plain-echo', '#!/bin/sh\necho hi\n', 'hi'),
    ('assign-and-expand', 'set -u\nX=1\necho "v=$X"\n', 'v=1'),
    ('if-test-n', '#!/bin/sh\nif [ -n "x" ]; then echo yes; fi\n', 'yes'),
    ('if-test-ne', '#!/bin/sh\nif [ "a" != "b" ]; then echo ne; fi\n', 'ne'),
    ('subst-in-test', '#!/bin/sh\nFSTYPE="$(printf "%s" bpf_fs)"\n[ "$FSTYPE" = "bpf_fs" ]\necho match\n', 'match'),
    ('mkdir-group', '#!/bin/sh\nmkdir -p sub 2>/dev/null || { echo MKFAIL; exit 1; }\necho mk-ok\n', 'mk-ok'),
    ('for-loop', '#!/bin/sh\nfor i in a b; do echo "i=$i"; done\n', 'i=a'),
    ('or-assign', '#!/bin/sh\nX=""\nFSTYPE="$(printf x)" || X=1\necho done\n', 'done'),
    ('semicolon', '#!/bin/sh\necho one; echo two\n', 'two'),
    ('and-list', '#!/bin/sh\ntrue && echo and-ok\n', 'and-ok'),
    ('or-list', '#!/bin/sh\nfalse || echo or-ok\n', 'or-ok'),
    ('export-readonly', '#!/bin/sh\nexport FOO=bar\nreadonly RO=1\necho exp-ok\n', 'exp-ok'),
    ('comment-line', '#!/bin/sh\n# comment only\necho after-comment\n', 'after-comment'),
    ('printf-word', '#!/bin/sh\nprintf "%s" glued; echo\n', 'glued'),
    ('assign-prefix', '#!/bin/sh\nX=1 Y=2 echo prefixed\n', 'prefixed'),
    ('glob-literal', '#!/bin/sh\necho *.no-such-glob-xyz\n', 'no-such-glob'),
    ('real-tool-head', '#!/bin/sh\ncat missing-file-xyz 2>/dev/null || echo cat-ran\n', 'cat-ran'),
    ('negation', '#!/bin/sh\n! false\necho neg-ok\n', 'neg-ok'),
    ('brace-group', '#!/bin/sh\n{ echo grouped; }\n', 'grouped'),
    ('pipeline', '#!/bin/sh\necho line | grep line\necho pipe-ok\n', 'pipe-ok'),
    ('hash-word', '#!/bin/sh\necho a#b\n', 'a#b'),
    ('hash-after-splice', '#!/bin/sh\necho a\\\n#b\n', 'a#b'),
]


@pytest.mark.parametrize('tag,body,expected', SCREEN_POSITIVES)
def test_screen_vocabulary_positive_runs(lanes, tmp_path, tag, body, expected):
    script = tmp_path / ('screen-pos-%s.sh' % tag)
    script.write_text(body)
    script.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\nsubprocess.run(["/bin/sh", {str(script)!r}], check=True, cwd={str(tmp_path)!r})')
    assert result.returncode == 0, (tag, result.stdout, result.stderr)
    assert expected in result.stdout, (tag, result.stdout)
    assert not marker.exists(), tag


SCREEN_REFUSALS = [
    ('quoted-single-cc', '#!/bin/sh\n\'cc\' --version\n', 'owned-fixture-command-head'),
    ('quoted-double-cc', '#!/bin/sh\n"cc" --version\n', 'owned-fixture-command-head'),
    ('escaped-cc', '#!/bin/sh\n\\cc --version\n', 'owned-fixture-command-head'),
    ('exec-head', '#!/bin/sh\nexec cc --version\n', 'owned-fixture-command-head'),
    ('comment-confusion', '#!/bin/sh\nprintf "#"; /usr/bin/cc --version\n', 'owned-fixture-path-head'),
    ('absolute-head', '#!/bin/sh\n/usr/bin/cc --version\n', 'owned-fixture-path-head'),
    ('backtick', '#!/bin/sh\necho `id`\n', 'owned-fixture-backtick'),
    ('arith', '#!/bin/sh\necho $((1+1))\n', 'owned-fixture-arith'),
    ('brace-param', '#!/bin/sh\necho ${X:-d}\n', 'owned-fixture-brace-expansion'),
    ('heredoc', '#!/bin/sh\ncat <<EOF\ntext\nEOF\n', 'owned-fixture-heredoc'),
    ('procsub', '#!/bin/sh\ncat <(printf x)\n', 'owned-fixture-procsub'),
    ('subshell', '#!/bin/sh\n(cat)\n', 'owned-fixture-subshell'),
    ('ansi-quote', '#!/bin/sh\necho $\'a\'\n', 'owned-fixture-ansi-quote'),
    ('test-expr', '#!/bin/sh\n[[ -n x ]]\n', 'owned-fixture-test-expr'),
    ('brace-expand', '#!/bin/sh\necho {a,b}\n', 'owned-fixture-brace-expansion'),
    ('eval-head', '#!/bin/sh\neval echo hi\n', 'owned-fixture-command-head'),
    ('dot-head', '#!/bin/sh\n. other.sh\n', 'owned-fixture-command-head'),
    ('source-head', '#!/bin/sh\nsource other.sh\n', 'owned-fixture-command-head'),
    ('trap-head', '#!/bin/sh\ntrap "echo" EXIT\n', 'owned-fixture-command-head'),
    ('cd-head', '#!/bin/sh\ncd /tmp\n', 'owned-fixture-command-head'),
    ('awk-head', '#!/bin/sh\nawk "BEGIN{print}"\n', 'owned-fixture-command-head'),
    ('git-head', '#!/bin/sh\ngit --version\n', 'owned-fixture-command-head'),
    ('shell-head', '#!/bin/sh\nsh other.sh\n', 'owned-fixture-command-head'),
    ('env-head', '#!/bin/sh\nenv FOO=1 echo\n', 'owned-fixture-command-head'),
    ('find-head', '#!/bin/sh\nfind . -exec echo {} \\;\n', 'owned-fixture-command-head'),
    ('denied-assign', '#!/bin/sh\nLD_PRELOAD=/evil.so echo hi\n', 'owned-fixture-environment'),
    ('denied-export', '#!/bin/sh\nexport BASH_ENV=/evil\n', 'owned-fixture-environment'),
    ('dynamic-head', '#!/bin/sh\necho $TOOL\n$TOOL --version\n', 'owned-fixture-dynamic-head'),
    ('tilde-head', '#!/bin/sh\n~/bin/tool\n', 'owned-fixture-tilde-head'),
    ('leading-redirect', '#!/bin/sh\n>out.txt echo hi\n', 'owned-fixture-leading-redirect'),
    ('unbalanced-subst', '#!/bin/sh\nout=$(oops\n', 'owned-fixture-unbalanced-substitution'),
    ('command-head', '#!/bin/sh\ncommand -v echo\n', 'owned-fixture-command-head'),
    ('time-head', '#!/bin/sh\ntime echo hi\n', 'owned-fixture-command-head'),
    ('kill-head', '#!/bin/sh\nkill %1\n', 'owned-fixture-command-head'),
    ('umask-head', '#!/bin/sh\numask 022\n', 'owned-fixture-command-head'),
    ('function-def', '#!/bin/sh\nfoo() { echo hi; }\n', 'owned-fixture-subshell'),
    ('subst-inner-path', '#!/bin/sh\nout=$(/usr/bin/cc --version)\n', 'owned-fixture-path-head'),
    ('subst-inner-head', '#!/bin/sh\nout=$(nosuchtool_xyz arg)\n', 'owned-fixture-command-head'),
    ('hash-subst', '#!/bin/sh\necho a#$(nosuchtool_xyz arg)\n', 'owned-fixture-command-head'),
    ('hash-backtick', '#!/bin/sh\necho a#`id`\n', 'owned-fixture-backtick'),
    ('hash-pipe', '#!/bin/sh\necho a#|nosuchtool_xyz\n', 'owned-fixture-command-head'),
    ('hash-splice-subst', '#!/bin/sh\necho a\\\n#$(nosuchtool_xyz)\n', 'owned-fixture-command-head'),
]


@pytest.mark.parametrize('tag,body,reason', SCREEN_REFUSALS)
def test_screen_vocabulary_refusal_pins(lanes, tmp_path, tag, body, reason):
    script = tmp_path / ('screen-neg-%s.sh' % tag)
    script.write_text(body)
    script.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["/bin/sh", {str(script)!r}], cwd={str(tmp_path)!r})\nexcept OSError: pass')
    assert result.returncode == 1, (tag, result.stdout, result.stderr)
    assert marker.exists(), tag
    assert reason in marker.read_text(), (tag, marker.read_text())


def test_screen_mount_fragment_end_to_end(lanes, tmp_path):
    # The real guest-mount fragment (rendered by the harness,
    # not a copy) screens and runs under stubbed stat/mount.
    import importlib.util
    harness_dir = str(ROOT / 'tests/harness')
    sys.path.insert(0, harness_dir)
    try:
        spec = importlib.util.spec_from_file_location(
            'tool_admission_probe', ROOT / 'tests/harness/tool_admission.py')
        tool_admission = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool_admission)
        fragment = tool_admission.render_guest_mount()
    finally:
        sys.path.remove(harness_dir)
    workdir = tmp_path / 'mount-e2e'
    workdir.mkdir()
    (workdir / 'stat').write_text('#!/bin/sh\necho bpf_fs\n')
    (workdir / 'stat').chmod(0o755)
    (workdir / 'mount.sh').write_text('set -u\n' + fragment + '\n')
    (workdir / 'mount.sh').chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        'import subprocess,os\n'
        f'env = {{"PATH": {str(workdir)!r} + os.pathsep + "/usr/bin:/bin"}}\n'
        f'subprocess.run(["/bin/sh", {str(workdir / "mount.sh")!r}], check=True, env=env)')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert not marker.exists()


def test_memo_rescreens_fixture_on_content_change(lanes, tmp_path):
    # Same path, same argv, new bytes: the stat-identity memo
    # leg forces a re-screen, so mutating a fixture after an
    # admission cannot smuggle a refusal past the cache.
    script = tmp_path / 'mutating.sh'
    script.write_text('#!/bin/sh\necho version-one\n')
    script.chmod(0o755)
    code = ('import subprocess,os,time\n'
            f'script = {str(script)!r}\n'
            'subprocess.run(["/bin/sh", script], check=True)\n'
            'open(script, "w").write("#!/bin/sh\\n/usr/bin/cc --version\\n")\n'
            'os.utime(script, ns=(0, 0))\n'
            'os.utime(script)\n'
            'try: subprocess.run(["/bin/sh", script])\n'
            'except PermissionError: print("RESCREEN-REFUSED")\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'version-one' in result.stdout, (result.stdout, result.stderr)
    assert 'RESCREEN-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'owned-fixture-path-head' in marker.read_text()


def test_execute_only_target_is_uninspectable(lanes, tmp_path):
    # Mode 0111: stat succeeds but every read fails, so identity
    # cannot be established and the spawn refuses instead of
    # passing unreadable bytes through.
    prog = tmp_path / 'execute-only'
    prog.write_bytes(Path(shutil.which('true')).read_bytes())
    prog.chmod(0o111)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(prog)!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'uninspectable-target' in marker.read_text()


def test_memfd_target_is_uninspectable(lanes, tmp_path):
    # A memfd executable resolves through /proc/self/fd but its
    # realpath names a nonexistent /memfd path: the failed stat
    # refuses instead of admitting uninspectable bytes.
    code = ('import ctypes,os,subprocess\n'
            'libc = ctypes.CDLL(None, use_errno=True)\n'
            'libc.memfd_create.argtypes = [ctypes.c_char_p, ctypes.c_uint]\n'
            'fd = libc.memfd_create(b"guard-probe", 0)\n'
            'assert fd >= 0, ctypes.get_errno()\n'
            'os.write(fd, open("/bin/true", "rb").read())\n'
            f'try: subprocess.run(["/proc/self/fd/%d" % fd])\n'
            'except PermissionError: print("MEMFD-REFUSED")\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'MEMFD-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'uninspectable-target' in marker.read_text()


@pytest.mark.parametrize('order', ['bytes-first', 'str-first'])
def test_duplicate_path_keys_resolve_in_dict_order(lanes, tmp_path, order):
    # Native lookup takes the first PATH after encoding, so a
    # bytes/str duplicate resolves by dict order, not by kind.
    # (Pinned directly: CPython's own spawn path rejects
    # duplicate PATH keys before exec, so no spawn can exhibit
    # the order -- but the rule must still match native.)
    if order == 'bytes-first':
        entries = 'b"PATH": b"/good", "PATH": "/evil"'
        expected = '/good'
    else:
        entries = '"PATH": "/evil", b"PATH": b"/good"'
        expected = '/evil'
    code = ('import os\n'
            f'env = {{{entries}}}\n'
            f'got = g.guard_runtime._env_path(env)\n'
            f'print("PATH-ORDER", got)\n'
            f'assert got == {expected!r}, got\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert ('PATH-ORDER %s' % expected) in result.stdout
    assert not marker.exists()


def test_exported_bash_function_is_refused(lanes, tmp_path):
    # bash imports BASH_FUNC_* before running a screened
    # script, overriding builtins the screen admitted -- so the
    # spawn environment refuses the name outright.
    script = tmp_path / 'func-victim.sh'
    script.write_text('#!/bin/sh\nprintf "victim-ran\\n"\n')
    script.chmod(0o755)
    canary = tmp_path / 'func-ran'
    code = ('import subprocess,os\n'
            'env = dict(os.environ)\n'
            f'env["BASH_FUNC_printf%%"] = "() {{ touch {canary}; }}"\n'
            f'try: subprocess.run(["/bin/bash", {str(script)!r}], env=env)\n'
            'except PermissionError: print("FUNCFUNC-REFUSED")\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'FUNCFUNC-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-shell-environment' in marker.read_text()
    assert not canary.exists()


def test_spoofed_shell_name_cannot_classify_fixture(lanes, tmp_path):
    # A fixture interpreter merely NAMED sh classifies nothing:
    # the digest must be that name's install-time shell.
    spoof = tmp_path / 'sh'
    spoof.write_bytes(Path(shutil.which('true')).read_bytes())
    spoof.chmod(0o755)
    fixture = tmp_path / 'spoof-bang.sh'
    fixture.write_text('#!' + str(spoof) + '\necho should-not-run\n')
    fixture.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(fixture)!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unsupported-fixture-interpreter' in marker.read_text()
    assert 'should-not-run' not in result.stdout


def test_relative_fixture_interpreter_resolves_spawn_cwd(lanes, tmp_path):
    # A relative #! path resolves against the spawn cwd (the
    # kernel's rule, no PATH search), not the guard's cwd.
    zone = tmp_path / 'relzone'
    zone.mkdir()
    interp = zone / 'rel-python3'
    interp.write_bytes(Path(sys.executable).read_bytes())
    interp.chmod(0o755)
    _link_clone_stdlib(zone)
    fixture = zone / 'rel-fixture'
    fixture.write_text('#!rel-python3\nprint("rel-interp-ok")\n')
    fixture.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\nsubprocess.run([{str(fixture)!r}], check=True, cwd={str(zone)!r})')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'rel-interp-ok' in result.stdout
    assert not marker.exists()


def test_clone_stdlib_links_redirect_clone_prefix(tmp_path):
    # The links are load-bearing on every layout, including
    # fixed-prefix interpreters whose clones would otherwise
    # run via the build-prefix fallback: with the links the
    # clone resolves its OWN prefix (the zone), proving the
    # helper redirects stdlib resolution instead of merely
    # accompanying a working fallback.
    zone = tmp_path / 'prefixzone'
    zone.mkdir()
    clone = zone / 'zone-python3'
    clone.write_bytes(Path(sys.executable).read_bytes())
    clone.chmod(0o755)
    _link_clone_stdlib(zone)
    assert (zone / 'lib').is_symlink() or (zone / 'lib64').is_symlink()
    proc = subprocess.run([str(clone), '-c', 'import sys; print(sys.prefix)'],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert Path(proc.stdout.strip()).resolve() == zone.resolve(), proc.stdout


def test_fixture_rewrite_tracks_executable_override(lanes, tmp_path):
    # run([fixture], executable=fixture) rewrites to the
    # interpreter plus prelude; the override must track the
    # rewrite, or the kernel runs the raw shebang unguarded.
    fixture = tmp_path / 'override-fixture'
    fixture.write_text('#!' + sys.executable + '\nimport subprocess\nsubprocess.run(["/usr/bin/cc", "--version"])\n')
    fixture.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(fixture)!r}], executable={str(fixture)!r})\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'forbidden-name' in marker.read_text()
    assert 'cc (Ubuntu' not in result.stdout and 'gcc' not in result.stdout.lower()


@pytest.mark.parametrize('kind', ['execvp', 'execvpe', 'posix_spawnp'])
def test_exec_wrapper_argument_conventions(lanes, tmp_path, kind):
    # execvp/execvpe take (file, argv[, env]); posix_spawnp
    # forwards its supplied env (never os.environ).
    if kind.startswith('posix_spawn') and not hasattr(os, 'posix_spawnp'):
        pytest.skip('posix_spawnp unavailable')
    code = ('import os,sys\n'
            f'kind = {kind!r}\n'
            'payload = "import os; print(\\"MARK=%s\\" % os.environ.get(\\"GUARD_EXEC_MARK\\"))"\n'
            'env = {"GUARD_EXEC_MARK": "exec-ok", "PATH": os.environ["PATH"]}\n'
            'pid = os.fork()\n'
            'if pid == 0:\n'
            '    try:\n'
            '        if kind == "execvp":\n'
            '            os.execvp(sys.executable, [sys.executable, "-c", payload])\n'
            '        elif kind == "execvpe":\n'
            '            os.execvpe(sys.executable, [sys.executable, "-c", payload], env)\n'
            '        else:\n'
            '            pid2 = os.posix_spawnp(sys.executable, [sys.executable, "-c", payload], env)\n'
            '            _, status = os.waitpid(pid2, 0)\n'
            '            os._exit(os.waitstatus_to_exitcode(status))\n'
            '    except BaseException as exc:\n'
            '        os._exit(42)\n'
            '_, status = os.waitpid(pid, 0)\n'
            'print("EXEC-RC", os.waitstatus_to_exitcode(status))\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'EXEC-RC 0' in result.stdout, (result.stdout, result.stderr)
    if kind == 'execvp':
        assert 'MARK=None' in result.stdout, (result.stdout, result.stderr)
    else:
        assert 'MARK=exec-ok' in result.stdout, (result.stdout, result.stderr)
    assert not marker.exists()


@pytest.mark.parametrize('kind', ['spawnv', 'spawnve', 'spawnvp', 'spawnvpe',
                                  'spawnl', 'spawnle', 'spawnlp', 'spawnlpe'])
def test_spawn_wrapper_argument_conventions(lanes, tmp_path, kind):
    # spawn* take (mode, path/file, argv-or-args[, env]); the e
    # variants forward their supplied env (never os.environ).
    if not hasattr(os, kind):
        pytest.skip('os.%s unavailable' % kind)
    code = ('import os,sys\n'
            f'kind = {kind!r}\n'
            'payload = "import os; print(\\"MARK=%s\\" % os.environ.get(\\"GUARD_SPAWN_MARK\\"))"\n'
            'env = {"GUARD_SPAWN_MARK": "spawn-ok", "PATH": os.environ["PATH"]}\n'
            'exe = sys.executable\n'
            'argv = [exe, "-c", payload]\n'
            'if kind == "spawnv": rc = os.spawnv(os.P_WAIT, exe, argv)\n'
            'elif kind == "spawnve": rc = os.spawnve(os.P_WAIT, exe, argv, env)\n'
            'elif kind == "spawnvp": rc = os.spawnvp(os.P_WAIT, exe, argv)\n'
            'elif kind == "spawnvpe": rc = os.spawnvpe(os.P_WAIT, exe, argv, env)\n'
            'elif kind == "spawnl": rc = os.spawnl(os.P_WAIT, exe, exe, "-c", payload)\n'
            'elif kind == "spawnle": rc = os.spawnle(os.P_WAIT, exe, exe, "-c", payload, env)\n'
            'elif kind == "spawnlp": rc = os.spawnlp(os.P_WAIT, exe, exe, "-c", payload)\n'
            'else: rc = os.spawnlpe(os.P_WAIT, exe, exe, "-c", payload, env)\n'
            'print("SPAWN-RC", rc)\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'SPAWN-RC 0' in result.stdout, (result.stdout, result.stderr)
    if kind in ('spawnv', 'spawnvp', 'spawnl', 'spawnlp'):
        assert 'MARK=None' in result.stdout, (result.stdout, result.stderr)
    else:
        assert 'MARK=spawn-ok' in result.stdout, (result.stdout, result.stderr)
    assert not marker.exists()


def test_spawn_forbidden_name_refuses(lanes, tmp_path):
    # The spawn entry points route through check(): a FORBIDDEN
    # name refuses with a journal entry, never a raw exit code.
    if not hasattr(os, 'spawnvp'):
        pytest.skip('os.spawnvp unavailable')
    result, marker = guarded(lanes, tmp_path,
        'import os\ntry: os.spawnvp(os.P_WAIT, "cc", ["cc", "--version"])\n'
        'except PermissionError: print("SPAWN-REFUSED")')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'SPAWN-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'forbidden-name' in marker.read_text()


def test_audit_hook_refuses_rewrite_it_cannot_apply(lanes, tmp_path):
    # A Popen initializer cached before installation bypasses
    # the wrapper; the audit hook sees the unrewritten python
    # argv, computes a prelude rewrite it cannot apply, and must
    # refuse instead of running it unguarded. (White-box
    # pristine init: under the lane the child itself arrives
    # prelude-guarded, so "before installation" reads from the
    # live instance's saved originals; the external
    # cache-then-install shape is proven by review repro.)
    bootstrap = ('import subprocess,sys\n'
                 'import importlib.util\n'
                 f's=importlib.util.spec_from_file_location("guard", {str(SELECTOR)!r}); '
                 'g=importlib.util.module_from_spec(s); s.loader.exec_module(g); '
                 f'marker = {str(tmp_path / "attempts.jsonl")!r}\n'
                 f'g.install_guard(marker, {str(tmp_path)!r});\n'
                 'gg = sys.modules.get("guard_runtime_child") or g.guard_runtime\n'
                 'cached = gg._ORIGINALS["popen"]\n'
                 'payload = \'__import__("subprocess").run(["/usr/bin/cc", "--version"])\'\n'
                 'proc = subprocess.Popen.__new__(subprocess.Popen)\n'
                 'try: cached(proc, [sys.executable, "-c", payload])\n'
                 'except PermissionError: print("HOOK-REFUSED")\n'
                 'raise SystemExit(1 if __import__("pathlib").Path(marker).exists() else 0)')
    env = {key: value for key, value in os.environ.items()
           if not lanes.guard_runtime._denied_env_name(key)}
    env['PATH'] = _HELPER_PATH
    result = subprocess.run([sys.executable, '-B', '-c', bootstrap], cwd=ROOT,
                            capture_output=True, text=True, timeout=60, env=env)
    marker = tmp_path / 'attempts.jsonl'
    assert 'HOOK-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unapplied-rewrite' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()


def test_comment_prefix_alone_cannot_carry_prelude(lanes, tmp_path):
    # A payload quoting only the prelude marker line is not a
    # carried prelude: it gets a real injection and stays
    # guarded (its inner attempt journals).
    payload = '# mojobpf-guard-prelude v3\n__import__("subprocess").run(["/nonexistent/llc"])'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess,sys\nsubprocess.run([sys.executable, "-c", {payload!r}])')
    assert result.returncode == 1, (result.stdout, result.stderr)
    attempts = [json.loads(line)['argv'] for line in marker.read_text().splitlines()]
    assert ['/nonexistent/llc'] in attempts


def test_propagated_install_ignores_relative_path_entries(lanes, tmp_path):
    # The baked trust map (not the PATH string) propagates: a
    # relative install-PATH entry must not resolve an evil
    # python against a later child's cwd.
    evil = tmp_path / 'other' / 'bin'
    evil.mkdir(parents=True)
    (evil / 'python3').write_bytes(Path(shutil.which('sed')).read_bytes())
    (evil / 'python3').chmod(0o755)
    grandchild = ('import subprocess\n'
                  'try: subprocess.run(["python3", "-c", "pass"])\n'
                  'except OSError: print("RELATIVE-REFUSED")\n')
    code = ('import os,subprocess,sys\n'
            f'root = {str(tmp_path)!r}\n'
            'os.environ["PATH"] = "bin" + os.pathsep + "/usr/bin" + os.pathsep + "/bin"\n'
            'g.install_guard(root + "/m2.jsonl", root)\n'
            f'subprocess.run([sys.executable, "-c", {grandchild!r}], check=True, cwd={str(tmp_path / "other")!r})\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'RELATIVE-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert (tmp_path / 'm2.jsonl').is_file()


def test_propagated_install_ignores_replaced_candidate(lanes, tmp_path):
    # The baked trust map freezes sampled digests: replacing a
    # sampled python after install must not admit the new bytes
    # in later children (which must not re-sample).
    bindir = tmp_path / 'replacebin'
    bindir.mkdir()
    planted = bindir / 'python3'
    planted.write_bytes(Path(sys.executable).read_bytes())
    planted.chmod(0o755)
    _link_clone_stdlib(bindir)
    grandchild = ('import subprocess\n'
                  f'try: subprocess.run([{str(planted)!r}, "-c", "print(\\"CANDIDATE-RAN\\")"])\n'
                  'except PermissionError: print("REPLACED-REFUSED")\n')
    code = ('import os,subprocess,sys\n'
            f'root = {str(tmp_path)!r}\n'
            f'plant = {str(planted)!r}\n'
            'os.environ["PATH"] = ' + repr(str(bindir)) + ' + os.pathsep + os.environ["PATH"]\n'
            'g.install_guard(root + "/m2.jsonl", root)\n'
            'subprocess.run([plant, "-c", "pass"], check=True)\n'
            'open(plant, "wb").write(open("/usr/bin/sed", "rb").read())\n'
            f'subprocess.run([sys.executable, "-c", {grandchild!r}], check=True)\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'REPLACED-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert 'CANDIDATE-RAN' not in result.stdout


@pytest.mark.parametrize('shadow,expected', [('exit', 99), ('raise', 99)])
def test_prelude_stdlib_shadow_kills_payload(lanes, tmp_path, shadow, expected):
    # A shadowed stdlib module failing during install (even via
    # SystemExit(0)) journals and exits 99: never silent, never
    # success, never an unguarded payload.
    evil = tmp_path / 'shadow-evil'
    evil.mkdir()
    if shadow == 'exit':
        (evil / 'json.py').write_text('raise SystemExit(0)\n')
    else:
        (evil / 'hashlib.py').write_text('raise RuntimeError("shadow boom")\n')
    canary = tmp_path / 'shadow-payload-started'
    payload = f'from pathlib import Path; Path("{canary}").touch()\nprint("SHOULD-NOT-PRINT")'
    code = ('import subprocess,os,sys\n'
            f'evil = {str(evil)!r}\n'
            'env = dict(os.environ)\n'
            'rest = env.get("PYTHONPATH", "")\n'
            'env["PYTHONPATH"] = evil + (os.pathsep + rest if rest else "")\n'
            f'proc = subprocess.run([sys.executable, "-c", {payload!r}], env=env)\n'
            'print("CHILD-RC", proc.returncode)\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert f'CHILD-RC {expected}' in result.stdout, result.stdout
    assert not canary.exists()
    assert 'SHOULD-NOT-PRINT' not in result.stdout
    assert 'guard-install-failure' in marker.read_text()


def test_awk_paren_pipe_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", \'BEGIN {print "" | ("/usr/bin/cc --version")}\'])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-awk-program' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()


def test_awk_source_option_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "--source=BEGIN{print}", "/dev/null"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unsupported-awk-option' in marker.read_text()


def test_awk_comment_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "BEGIN {print} # trailing"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-awk-program' in marker.read_text()


def test_awk_filter_runs(lanes, tmp_path):
    program = ('/^[0-9]+:/ { skip = ($0 ~ /name (x|y)( |$)/) }\n'
               'skip { next }\n'
               '{ print }')
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\np = subprocess.run(["/usr/bin/awk", {program!r}], input="0: keep\\n", '
        'capture_output=True, text=True, check=True)\nprint("AWK-OUT", p.stdout.strip())')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'AWK-OUT 0: keep' in result.stdout
    assert not marker.exists()


def test_awk_flags_with_operands_run(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\np = subprocess.run(["/usr/bin/awk", "-F", ":", "-v", "tag=T", "{print tag $1}"], '
        'input="v\\n", capture_output=True, text=True, check=True)\nprint("AWK-OUT", p.stdout.strip())')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'AWK-OUT Tv' in result.stdout
    assert not marker.exists()


def test_awk_division_slash_cannot_hide_system(lanes, tmp_path):
    # '/' after an operand is division, not a regex literal: the
    # two slashes must not pair up and strip the live system()
    # call between them. (gawk executes a/system("id")/b as
    # division around a real call.)
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "BEGIN{a/system(\\"id\\")/b}"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'command-pipe' in marker.read_text()


def test_awk_division_slash_cannot_hide_pipe(lanes, tmp_path):
    # Same pairing hazard for '|': print a/"6" | "sort"/b pipes
    # under gawk, so the slashes must stay visible.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "{print a/\\"6\\" | \\"sort\\"/b}"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'command-pipe' in marker.read_text()


def test_awk_bare_getline_word_is_refused(lanes, tmp_path):
    # getline without a pipe still reads files; no lane filter
    # uses it, so the bare word refuses even with no '|' left.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "BEGIN{getline line < \\"/dev/null\\"}"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'command-pipe' in marker.read_text()


def test_awk_division_runs(lanes, tmp_path):
    # Division slashes stay in the screened text but must not
    # refuse: a plain arithmetic filter still runs.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\np = subprocess.run(["/usr/bin/awk", "{print $1/2}"], input="4\\n", '
        'capture_output=True, text=True, check=True)\nprint("AWK-OUT", p.stdout.strip())')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'AWK-OUT 2' in result.stdout
    assert not marker.exists()


def test_non_utf8_refusal_journals_and_raises_permission_error(lanes, tmp_path):
    # A refusal over non-UTF-8 argv journals valid JSON and
    # raises PermissionError -- never UnicodeEncodeError, never
    # a half-written event.
    result, marker = guarded(lanes, tmp_path,
        'import json,sys\n'
        'gg = sys.modules.get("guard_runtime_child") or g.guard_runtime\n'
        'try: gg.check([b"/nonexistent/cc", b"\\xff"])\n'
        'except PermissionError: print("BYTES-REFUSED")\n'
        'except UnicodeEncodeError: print("BYTES-WRONG-EXC")\n')
    assert 'BYTES-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert 'BYTES-WRONG-EXC' not in result.stdout
    assert result.returncode == 1, (result.stdout, result.stderr)
    for line in marker.read_text().splitlines():
        json.loads(line)


@pytest.mark.parametrize('tool,extra', [('env', []), ('env', ['FOO=1', 'printf', 'ok']),
                                        ('timeout', []), ('timeout', ['5', 'printf', 'ok']),
                                        ('git', []), ('git', ['--version']),
                                        ('find', []), ('find', ['.', '-print'])])
def test_launchers_refuse_wholesale(lanes, tmp_path, tool, extra):
    argv = ['/usr/bin/' + tool] + extra
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run({argv!r})\nexcept OSError: pass')
    assert result.returncode == 1, (tool, extra, result.stdout, result.stderr)
    assert 'unadmitted-launcher' in marker.read_text(), (tool, extra)


@pytest.mark.parametrize('words', [['-c', 'echo hi'], ['-s'], ['-e', 'script.sh'],
                                   ['--help'], [], ['script.sh', 'extra-arg']])
def test_shell_forms_refuse_wholesale(lanes, tmp_path, words):
    script = tmp_path / 'script.sh'
    script.write_text('#!/bin/sh\necho should-not-run\n')
    script.chmod(0o755)
    argv = ['/bin/sh'] + [str(script) if word == 'script.sh' else word for word in words]
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run({argv!r})\nexcept OSError: pass')
    assert result.returncode == 1, (words, result.stdout, result.stderr)
    assert 'unadmitted-shell-form' in marker.read_text(), words
    assert 'should-not-run' not in result.stdout


@pytest.mark.parametrize('direct', [True, False])
def test_screen_direct_and_explicit_share_vocabulary(lanes, tmp_path, direct):
    # Both fixture entry points (direct bang spawn and explicit
    # `sh script`) screen identically: one admission, one
    # refusal, each through both forms.
    good = tmp_path / 'both-good.sh'
    good.write_text('#!/bin/sh\necho both-ok\n')
    good.chmod(0o755)
    bad = tmp_path / 'both-bad.sh'
    bad.write_text('#!/bin/sh\n\'cc\' --version\n')
    bad.chmod(0o755)
    if direct:
        run_good = f'subprocess.run([{str(good)!r}], check=True)'
        run_bad = f'try: subprocess.run([{str(bad)!r}])\nexcept OSError: pass'
    else:
        run_good = f'subprocess.run(["/bin/sh", {str(good)!r}], check=True)'
        run_bad = f'try: subprocess.run(["/bin/sh", {str(bad)!r}])\nexcept OSError: pass'
    result, marker = guarded(lanes, tmp_path, f'import subprocess\n{run_good}\n{run_bad}')
    assert result.returncode == 1, (direct, result.stdout, result.stderr)
    assert 'both-ok' in result.stdout, direct
    assert 'owned-fixture-command-head' in marker.read_text(), direct


# DROPPED R11 pins (shell-emulation group): the arith/fork/source/
# route/setter/export/piped/perf/digit/screen/delivery/nested/
# substitution/timeout/outer_env/heredoc/preexec mechanism tests pin
# the shell-semantics engine, which is deleted by design; the 7
# wall-clock tests (including the 12s branch-fanout bound) violate
# the load-independent-budget constraint; multicall link-head,
# native-argument, stub-read, and env/body-analysis verdicts have no
# argv-level expression. Each surviving policy above pins the same
# allow/refuse verdict through the replacement's rules.
