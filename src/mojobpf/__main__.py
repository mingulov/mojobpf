# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""``python -m mojobpf``: the same command as the console script."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
