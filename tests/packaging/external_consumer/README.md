<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# External consumer canary

This directory is a small external consumer of MojoBPF, kept local
for canary testing. It owns its manifest (`mojobpf.toml`) and its
Mojo XDP counter source (`canary.mojo`): no compiler internals, no
copied SDK implementation, no path back into the MojoBPF tree.

`canary.mojo` counts invocations: on every run it adds one to entry
0 of the single-entry array map and returns `2` (`XDP_PASS`). With
the value initialized to 41 by userspace, two sequential runs
observe exactly 42 then 43.

`tests/packaging/test_installed_package.py` builds it with the installed
`mojobpf` command and a lockfile that `mojobpf lock` writes, and checks
the exact kernel result.
