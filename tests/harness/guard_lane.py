# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Load the lane runner and run code under its tool guard, for tests."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SELECTOR = ROOT / 'ci/test_lanes.py'
_HELPER_PATH = os.environ.get('PATH', os.defpath)
_HELPER_TEMPS = {key: os.environ[key] for key in ('TMPDIR', 'TEMP', 'TMP') if key in os.environ}


@pytest.fixture
def lanes():
    assert SELECTOR.is_file(), 'executable lane ownership is missing'
    spec = importlib.util.spec_from_file_location('ci_test_lanes_contract', SELECTOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def guarded(lanes, tmp_path, code):
    marker = tmp_path / 'attempts.jsonl'
    bootstrap = ('import importlib.util; '
                 f's=importlib.util.spec_from_file_location("guard", {str(SELECTOR)!r}); '
                 'g=importlib.util.module_from_spec(s); s.loader.exec_module(g); '
                 f'g.install_guard({str(marker)!r}, {str(tmp_path)!r});\n' + code +
                 f'\nraise SystemExit(1 if __import__("pathlib").Path({str(marker)!r}).exists() else 0)')
    # The child installs from collection-time trust inputs: denied
    # names scrubbed, PATH and temp dirs reset. Anything else
    # (HOME, CI_OWNED_*, lane vars) inherits, so propagation tests
    # keep working and the install cannot see test mutations.
    denied = lanes.guard_runtime._denied_env_name
    env = {key: value for key, value in os.environ.items() if not denied(key)}
    env['PATH'] = _HELPER_PATH
    for key in ('TMPDIR', 'TEMP', 'TMP'):
        if key in _HELPER_TEMPS:
            env[key] = _HELPER_TEMPS[key]
        else:
            env.pop(key, None)
    # Without stdin=DEVNULL a socket would make each bash read ~/.bashrc.
    result = subprocess.run([sys.executable, '-B', '-c', bootstrap], cwd=ROOT,
                            stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=60, env=env)
    return result, marker


def _link_clone_stdlib(workdir):
    # A byte-copy of sys.executable only stays functional when
    # its computed prefix offers the standard library. A fixed
    # /usr install falls back to its build prefix, but a
    # relocated build (python-build-standalone, a venv base)
    # finds nothing and the clone dies before running. Link the
    # running interpreter's library dirs next to the copy so the
    # clone resolves stdlib (and the same site-packages) from
    # its own prefix on every layout. The guard samples file
    # digests, so sibling links are invisible to it.
    home = Path(sys.base_prefix)
    for name in ('lib', 'lib64'):
        src = home / name
        if src.is_dir():
            os.symlink(src, Path(workdir) / name)
