<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# 1.0.3 candidate evidence: compilation and static inspection only

The default example is genuine Mojo source. Its little-endian, relocatable
EM_BPF ELF is 3,480 bytes; the XDP section exports `xdp_entry`, the sole
BTF array map has a four-byte key, eight-byte value and one entry, the
license is `Apache-2.0 WITH LLVM-exception`, and helper IDs are 1 and 2.
This describes object bytes, not runtime behavior.

## Verified source quickstart at the 1.0.3 Beta tag

At [`01d97cd`](https://github.com/mingulov/mojobpf/commit/01d97cd92c39f38e4ef258fd2e1b9c659965270c),
both the [Ubuntu 24.04 checkout](https://github.com/mingulov/mojobpf/actions/runs/50313822982/job/155198629290)
and the [Fedora 44 source distribution](https://github.com/mingulov/mojobpf/actions/runs/50313822982/job/155198630168)
passed the first build and inspection. With networking then disabled, each job
changed the increment to two, observed the new ELF digest, restored the
original digest and checked that a syntax error left the last good object
intact. The table below gives the two digests. These jobs exercised the
compiler and ELF inspector without kernel loading.

## Earlier development runs

The following failures are historical and were resolved for the two
environments above.

- [Fedora 44 source-archive job](https://github.com/mingulov/mojobpf/actions/runs/50065611327/job/154347420140)
  at `e58a0010e90f124608aef4979499e1835cccb7c5`: non-root linux/amd64,
  glibc 2.43, image `sha256:b189269dfee735c54ebcd3b4e43ff2dc0d4a4b07855468970217c9df57968eb0`,
  Pixi 0.83.0, frozen `llvm7` environment, `sh quickstart/counter`.
  The first build in a Git-free archive succeeded in 36.650 seconds;
  cache and environment each reported 2.5 GiB. Lowerer, LLVM 22.1.7
  headers, linked library, llvm-config, opt and llc came from the
  selected environment. The **job failed** on the subsequent offline
  +2 source edit because that revision still treated the changed scalar
  as a change to the stack-offset set.
- [Ubuntu 24.04 checkout job](https://github.com/mingulov/mojobpf/actions/runs/50065611327/job/154347420969)
  at the same revision: x86-64, glibc 2.39, minimal image
  `sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a`.
  Pixi 0.83.0 failed before package resolution: no system CA bundle.
  This is **not** a successful Ubuntu first run. Updated bootstrap guidance
  preserves verified TLS; the local fixes require a new clean-host run.
- Local compiler-only replay at commit
  `69a0a6aeb589a91286025b9302e31b09f4c3b65d`: Debian 13 x86-64, Mojo
  1.2.0 (2016d0cd), independent LLVM 22.1.8 (Debian CMake package) and
  22.1.7 (conda-forge headers, library and tools). Both compiled the
  original, +2 edit and restoration from source, verified the evidence
  hashes and rejected a syntax error without replacing the previous
  objects. These development-host runs are not clean environment tests.

| Counter | SHA-256 of object, same on both LLVM patches |
|---|---|
| Original and restored | `b74df864b37aaf41b1f7628b36859fe035e27cff7bf853f1e325ce9b6dae946e` |
| Scalar increment 2 | `0c64ad9a864c85c6479ece91c537bbae260181b40d8cea9f1e9ff0780bf6a504` |

No program was loaded, attached or test-run in these workflows. The
1.0.3 development wheel built with setuptools 80.10.2 had 57 files:
the direct build and rebuild from the Git-free sdist matched every
[extracted checksum](checksums-1.0.3.md). The freshly installed rebuilt
wheel reported `mojobpf 1.0.3 (sdk 1.8)`. The source archive's exact file
inventory and documentation links also passed.

The source quickstart checks do not qualify a guest kernel or establish
that a release has been published. See [the releases page](https://github.com/mingulov/mojobpf/releases)
for published assets.
