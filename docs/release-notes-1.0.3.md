<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF 1.0.3 Beta

The source archive now includes a compiler environment separate from the
wheel and release pins. Run `sh quickstart/counter` to compile the real
Mojo invocation counter and inspect its BPF ELF. Edit a copy and rerun
without rebuilding the native lowerer. The normal frontend, IR checks,
adapter, backend, source-license validation and object checks still run.

A schema-1 local compiler lock explicitly distinguishes build/inspection
from loader qualification. Omitting `bpftool` from an ordinary full lock
is still an error. The package does not bundle proprietary compiler
binaries or grant new rights to redistribute the toolchain.

See the [install guide](install.md#portable-source-build) and the
[candidate evidence](https://github.com/mingulov/mojobpf/blob/v1.0.3/docs/evidence-1.0.3.md). No guest, deployment or
release claim is inherited from 1.0.2.
