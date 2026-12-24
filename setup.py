# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Setuptools shim; all project metadata lives in ``pyproject.toml``."""

from setuptools import setup
from setuptools.command.sdist import sdist as _Sdist


class _NeutralOwnerSdist(_Sdist):
    """``sdist`` that does not record the build account."""

    def initialize_options(self) -> None:
        super().initialize_options()
        # Set neutral tar headers, not filesystem ownership. Explicit
        # --owner and --group options can still override these defaults.
        self.owner = self.group = "root"


setup(cmdclass={"sdist": _NeutralOwnerSdist})
