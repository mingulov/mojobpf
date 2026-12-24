# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Run the lowerer and the LLVM tools for the tests in this directory.

MOJOBPF_LOWER selects an existing build; otherwise a temporary one is made.
MOJOBPF_LLVM_CONFIG may select llvm-config. A missing tool fails a test.
"""

import functools
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
# What the pinned Mojo writes for an x86-64 host.
LAYOUT = ("e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-"
          "n8:16:32:64-S128")
FEATURES = (
    "+adx,+aes,+avx,+avx2,+avx512bf16,+avx512bitalg,+avx512bw,"
    "+avx512cd,+avx512dq,+avx512f,+avx512ifma,+avx512vbmi,"
    "+avx512vbmi2,+avx512vl,+avx512vnni,+avx512vpopcntdq,+bmi,+bmi2,"
    "+clflushopt,+clwb,+clzero,+crc32,+cx16,+cx8,+f16c,+fma,"
    "+fsgsbase,+fxsr,+gfni,+invpcid,+lzcnt,+mmx,+movbe,+mwaitx,"
    "+pclmul,+pku,+popcnt,+prfchw,+rdpid,+rdpru,+rdrnd,+rdseed,"
    "+sahf,+sha,+shstk,+sse,+sse2,+sse3,+sse4.1,+sse4.2,+sse4a,"
    "+ssse3,+vaes,+vpclmulqdq,+wbnoinvd,+x87,+xsave,+xsavec,"
    "+xsaveopt,+xsaves"
)
ATTRS = ('attributes #0 = { "target-cpu"="znver4" "target-features"="'
         + FEATURES + '" }\n')


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, **kwargs):
    return subprocess.run([str(a) for a in argv], capture_output=True,
                          text=True, timeout=600, **kwargs)


def checked(argv, **kwargs):
    result = run(argv, **kwargs)
    assert result.returncode == 0, f"{argv}: {result.stdout}{result.stderr}"
    return result


def llvm_config():
    config = os.environ.get("MOJOBPF_LLVM_CONFIG") or shutil.which("llvm-config")
    assert config, "ENVIRONMENT FAILURE: llvm-config missing"
    return config


def llvm_tool(name):
    return Path(checked([llvm_config(), "--bindir"]).stdout.strip()) / name


@functools.lru_cache(maxsize=1)
def lower_tool():
    executable = os.environ.get("MOJOBPF_LOWER")
    if executable:
        assert Path(executable).is_file(), "ENVIRONMENT FAILURE: MOJOBPF_LOWER missing"
        return Path(executable)
    directory = tempfile.TemporaryDirectory(prefix="mojobpf-lower-build-")
    # Keep the owner alive for the complete process; its finalizer cleans up.
    lower_tool.owner = directory
    cmakedir = checked([llvm_config(), "--cmakedir"]).stdout.strip()
    checked(["cmake", "-S", ROOT / "compiler", "-B", directory.name,
             "-DLLVM_DIR=" + cmakedir, "-DBUILD_TESTING=OFF"])
    checked(["cmake", "--build", directory.name, "--parallel", "2"])
    return Path(directory.name) / "mojobpf-lower"
