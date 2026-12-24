# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Generate the adapter's admission descriptor from the registry.

``admission.json`` beside the packaged adapter service lists the
profiles the adapter admits. It is derived from
``mojobpf.capabilities.SUPPORTED_PROFILES`` and never edited by hand.
Run this script after changing that registry, then update the
``admission.json`` pin in ``toolchains.lock.json``.

``--check`` compares without writing. Exit codes: 0 written or
up-to-date; 1 drift under ``--check``. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

from mojobpf import capabilities  # noqa: E402

ADMISSION = os.path.join(
    REPO_ROOT, "src", "mojobpf", "resources", "adapter",
    capabilities.ADMISSION_FILENAME,
)


def render_admission() -> bytes:
    """Return the descriptor: registry order, ASCII, final newline."""
    document = {
        "schema_version": capabilities.ADMISSION_SCHEMA_VERSION,
        "generated_from": "mojobpf.capabilities.SUPPORTED_PROFILES",
        "profiles": {
            profile_id: asdict(profile)
            for profile_id, profile
            in capabilities.SUPPORTED_PROFILES.items()
        },
    }
    return (json.dumps(document, indent=2) + "\n").encode("ascii")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true")
    options = parser.parse_args(argv)
    body = render_admission()
    if options.check:
        with open(ADMISSION, "rb") as handle:
            if handle.read() == body:
                return 0
        print("%s differs from the capability registry" % ADMISSION)
        return 1
    with open(ADMISSION, "wb") as handle:
        handle.write(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
