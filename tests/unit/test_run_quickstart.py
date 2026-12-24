# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""ci/run_quickstart.py runs what docs/quickstart.md says."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ci"))
import run_quickstart  # noqa: E402

DOCUMENT = run_quickstart.DOCUMENT.read_text(encoding="utf-8")


def test_blocks_become_one_script_in_document_order(tmp_path):
    text = (
        "# T\n\n```bash\nmkdir work\ncd work\nname=kept\n```\n\n"
        "```text\nsample output, never run\n```\n\n"
        "`a.toml` (a comment):\n\n```toml\nx = \"$name\"\n```\n\n"
        "```bash\ncat a.toml; echo \"$name\"\n```\n"
    )
    done = subprocess.run(
        ["bash", "-c", run_quickstart.script(text)],
        cwd=tmp_path, capture_output=True, text=True, timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines() == [
        "== quickstart.md:3 (bash) ==",
        "== quickstart.md:15 (a.toml) ==",
        "== quickstart.md:19 (bash) ==",
        'x = "$name"',
        "kept",
    ]


def test_unnamed_file_block_is_refused():
    with pytest.raises(ValueError, match="line 3: a toml block"):
        run_quickstart.steps("Some prose.\n\n```toml\nx = 1\n```\n")


@pytest.mark.parametrize("block", [
    "* item\n\n  ```bash\n  true\n  ```\n",
    "> ```bash\n> true\n> ```\n",
    "~~~bash\ntrue\n~~~\n",
    "```bash title\ntrue\n```\n",
    "```bash\ntrue\n",
])
def test_block_that_would_be_skipped_is_refused(block):
    with pytest.raises(ValueError, match="start of the line"):
        run_quickstart.steps("```bash\ntrue\n```\n\n" + block)


def test_failing_command_and_absent_result_fail(tmp_path, monkeypatch, capsys):
    document = tmp_path / "quickstart.md"
    monkeypatch.setattr(run_quickstart, "DOCUMENT", document)
    document.write_text("```bash\nfalse\necho later\n```\n")
    assert run_quickstart.main([]) == 1
    assert "later" not in capsys.readouterr().out
    document.write_text("```bash\ntrue\n```\n")
    assert run_quickstart.main([]) == 1
    assert "does not show mojobpf-verify-kernel" in capsys.readouterr().out
    shown = "\n".join(run_quickstart.EXPECTED)
    document.write_text("```bash\ncat <<'E'\n%s\nE\n```\n" % shown)
    assert run_quickstart.main([]) == 0


def test_document_runs_as_written():
    kinds = [kind for _line, kind, _body in run_quickstart.steps(DOCUMENT)]
    assert kinds.count("counter.mojo") == kinds.count("mojobpf.toml") == 1
    commands = run_quickstart.script(DOCUMENT)
    # A reader pastes the commands: nothing to fill in.
    assert re.findall(r"<[a-z][\w-]*>", commands) == []
    assert "mojobpf verify --kernel --object" in commands
    assert "--kernels-lock" not in commands
    done = subprocess.run(
        ["bash", "-n", "-c", commands], capture_output=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
