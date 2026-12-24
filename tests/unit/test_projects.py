# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""What the host accepts from the guest that runs the user projects."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "harness"
))

import guest_proc  # noqa: E402
import projects  # noqa: E402

RESULTS = "".join(
    "PROJECT %s\n" % json.dumps({"name": name}) for name in projects.NAMES
)
BEGIN, END = "=== begin s.sh ===\n", "=== end s.sh ===\n"


def _boot(code, output):
    return projects.boot("/stage", "s.sh", "v6.12", lambda argv: (
        code, output
    ))


def test_guest_must_reach_the_end_and_exit_with_zero():
    good = BEGIN + RESULTS + END
    assert _boot(0, good) == good
    with pytest.raises(AssertionError, match="guest exit 1"):
        _boot(1, good)
    for code, output in ((0, BEGIN + RESULTS), (1, "no kernel")):
        with pytest.raises(guest_proc.GuestMissing, match="guest exit"):
            _boot(code, output)


def test_every_project_reports_exactly_once():
    assert sorted(projects.observations(RESULTS)) == sorted(projects.NAMES)
    first, rest = RESULTS.split("\n", 1)
    for output in ("Traceback: why\n" + rest, RESULTS + first + "\n",
                   "PROJECT {\"name\": \"exte\nTraceback: why\n" + rest):
        with pytest.raises(guest_proc.GuestMissing) as caught:
            projects.observations(output)
        assert "Traceback" not in output or "why" in str(caught.value)


def test_missing_drain_lines_fail_the_project():
    seen = {
        "roles": {"monitored": 1, "excl1": 2, "excl2": 3, "observer": 4},
        "counters": [500, 500, 0], "cpus": 1, "frames": "",
    }
    for drain in ([], [""], ["DRAINED"], ["DRAINED 500", "DISCARDED 0"]):
        with pytest.raises(AssertionError):
            projects.check("reserve", {**seen, "drain": drain}, "v6.12")
