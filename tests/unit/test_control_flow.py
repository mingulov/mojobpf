# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""The loop rule of Linux 6.6 on small instruction sequences."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from mojobpf.control_flow import Program  # noqa: E402

ADD, EXIT, HELPER = (0x07, 0, 0, 1), (0x95, 0, 0, 0), (0x85, 0, 0, 5)
CALL = (0x85, 0x10, 0, 0)


def goto(offset):
    return (0x05, 0, offset, 0)


def goto_if(offset):
    return (0x55, 0, offset, 0)


@pytest.mark.parametrize("code,calls,edge", [
    ([ADD, EXIT], {}, None),
    ([ADD, ADD, goto_if(-2), EXIT], {}, None),
    ([ADD, ADD, goto(-2)], {}, None),
    # 0 jumps to the head at 2; the loop's end at 1 runs on into it.
    ([goto(1), ADD, goto_if(-2), EXIT], {}, (1, 2)),
    ([goto(1), HELPER, goto_if(-2), EXIT], {}, (1, 2)),
    # A conditional jump may also run on into the head.
    ([goto(1), goto_if(1), goto_if(-2), EXIT], {}, None),
    # The same loop in a called function.
    ([CALL, EXIT, goto(1), ADD, goto_if(-2), EXIT], {0: 2}, (3, 4)),
    # A jump out of the code is not for this check.
    ([goto(9)], {}, None),
], ids=["straight", "jump-if", "jump", "runs-on", "after-a-call",
        "runs-on-from-a-jump", "in-a-function", "outside"])
def test_only_a_jump_may_close_a_loop(code, calls, edge):
    program = Program.__new__(Program)
    program.code, program.calls = code, calls
    assert program.refused_back_edge() == edge
