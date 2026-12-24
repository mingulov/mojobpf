#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Follow docs/quickstart.md as a reader would, on this machine.

The commands come from the document, so the two cannot drift apart.
Every ``bash`` block runs as written, in order and in one shell. A
file that the document shows, such as "`counter.mojo`:" followed by a
code block, is written where the reader would be at that point. The
document installs packages with sudo, so run this on a machine that
can be thrown away. ``--print`` shows the script and runs nothing.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCUMENT = ROOT / "docs" / "quickstart.md"

_FENCE = re.compile(r"^```(\w*)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
_ANY_FENCE = re.compile(r"```|~~~")
_FILE_NAME = re.compile(r"`([\w.-]+)`[^`]*:\s*\Z")
_END = "END_OF_QUICKSTART_FILE"

# What the output must show, besides an exit status of 0: the kernel
# accepted the object, and the map counted 3 and then 5 more packets.
EXPECTED = (
    "mojobpf-verify-kernel: status=pass stage=done",
    '"formatted":{"key":0,"value":3}',
    '"formatted":{"key":0,"value":8}',
)


def steps(text):
    """Return (line, kind, body) for each command block and shown file.

    ``kind`` is ``bash`` or the name of the file.
    """
    found = []
    # What is left without the blocks that this function understands.
    rest = _FENCE.sub(lambda match: "\n" * match[0].count("\n"), text)
    stray = _ANY_FENCE.search(rest)
    if stray is not None:
        raise ValueError(
            "line %d: a code block must begin and end with ``` at the "
            "start of the line" % (rest.count("\n", 0, stray.start()) + 1)
        )
    for match in _FENCE.finditer(text):
        language, body = match.groups()
        line = text.count("\n", 0, match.start()) + 1
        if language == "bash":
            found.append((line, "bash", body))
        elif language != "text":
            before = text[:match.start()].rstrip().rsplit("\n\n", 1)[-1]
            name = _FILE_NAME.search(before)
            if name is None:
                raise ValueError(
                    "line %d: a %s block needs its file name before it"
                    % (line, language or "plain")
                )
            found.append((line, name.group(1), body))
    return found


def script(text):
    """Return one shell script that follows the document."""
    parts = ["set -euo pipefail\n"]
    for line, kind, body in steps(text):
        parts.append("echo '== quickstart.md:%d (%s) =='\n" % (line, kind))
        if kind == "bash":
            parts.append(body)
        else:
            parts.append(
                "cat > '%s' <<'%s'\n%s%s\n" % (kind, _END, body, _END)
            )
    return "".join(parts)


def missing(output):
    """Return the expected results that ``output`` does not show."""
    return [want for want in EXPECTED if want not in output]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--print", action="store_true", dest="show",
        help="print the script and run nothing",
    )
    args = parser.parse_args(argv)
    commands = script(DOCUMENT.read_text(encoding="utf-8"))
    if args.show:
        sys.stdout.write(commands)
        return 0
    child = subprocess.Popen(
        ["bash", "-c", commands], cwd=ROOT, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        errors="replace",
    )
    output = []
    for line in child.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        output.append(line)
    status = child.wait()
    if status != 0:
        print("quickstart: the commands failed (exit %d)" % status)
        return 1
    absent = missing("".join(output))
    for want in absent:
        print("quickstart: the output does not show %s" % want)
    if not absent:
        print("quickstart: followed to the end")
    return 1 if absent else 0


if __name__ == "__main__":
    sys.exit(main())
