<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF compatibility (1.1)

What MojoBPF is tested with. Anything else may work, but nobody has checked
it.

## What Preview means

Some target profiles below are marked **preview**. They are tested like the
rest, but what they accept may still change. A **stable** profile is kept
within 1.x, and the SDK only gets new names there
(see [SDK versions](sdk.md#versions)). No status promises that a program is
fit for production, and MojoBPF makes no claim about speed.

## Kernels

| Kernel (x86-64) | Build pinned in `ci/kernels.lock.json` |
|---|---|
| 6.6 | `6.6.0-060600-generic` |
| 6.12 | `6.12.0-061200-generic` |
| 7.0.14 | `7.0.14-070014-generic` |
| 7.2 | `7.2.0-070200-generic` |
| 7.4 | `7.4.0-070400-generic` |

These are Ubuntu mainline builds, run in virtual machines with KVM. A pull
request is tested on 6.12; `main`, and so each release, on all five. Each
release has the kernel test report attached.

What is tested there:

* Programs with maps declared in the source run next to C programs that do
  the same, on the same input. Return values and map contents must be equal
  (`tests/kernel/test_corpus.py::test_programs_match_c`; the programs are in
  `tests/corpus/`).
* The examples' program types: XDP, tracepoint, socket filter, TC, uprobe,
  ring buffers and one function call, loaded and checked for results
  (`ci/run_vm_tests.py` lists the suites).
* Programs that the kernel must refuse are refused.

The suite of the installed package runs on 6.12 only, because a wheel does
not depend on the kernel.

Linux differs between versions in what its verifier accepts. Linux 6.6 does
not know a limit that a newer kernel knows, and 7.4 can refuse a loop that
older kernels accept; see the [SDK](sdk.md#loops). Linux 7 refuses to
test-run an XDP frame shorter than an Ethernet header, where 6.x runs it.

## Program types

| Profile | Status | Programs and maps |
|---|---|---|
| `linux-bpfel-v3` | stable | XDP and tracepoint `syscalls:sys_enter_getpid`; array, per-CPU array and ring buffer in the manifest |
| `linux-bpfel-v3-hash` | stable | the same, plus hash maps in the manifest |
| `-lru` | preview | the base profile plus LRU hash maps in the manifest |
| `-net` | preview | adds socket filters and TC classifiers, with two packet copy helpers |
| `-reserve` | preview | adds ring buffer reservation |
| `-subprog` | preview | adds one function that is not inlined and uses no maps |
| `-uprobe` | preview | adds one uprobe that reads the first argument (x86-64) |
| `-core` | preview | adds one CO-RE field read and one existence check |

`cpu` is BPF v3, little-endian. XDP attach to an interface and tcx are not
tested.

## Map kinds

| Kind | Declared in the source | In the manifest (1.0 interface) |
|---|---|---|
| array, per-CPU array | any profile | any profile, 1 to 4 entries |
| hash | any profile | `-hash`, 1 to 4 entries |
| LRU hash | any profile | `-lru`, 1 to 4 entries |
| per-CPU hash | any profile | no |
| ring buffer | no | any profile, 4096 or 131072 bytes |

Other kinds, such as LPM tries, are not supported. CO-RE programs are
described in [architecture](architecture.md#programs-with-co-re-relocations).

## Tools

| Part | Version |
|---|---|
| Build host | x86-64 Linux. Other systems are refused. The Mojo toolchain needs an x86-64-v3 CPU and glibc 2.34 |
| Mojo | 1.2.0 (`2016d0cd`) |
| LLVM | 22.1.8 (`llc`, `opt`, `mojobpf-lower`); the portable source build also has 22.1.7 |
| Python | 3.11 or later; the tests use 3.11.17 |
| Loader | `bpftool` 7.6.0 with libbpf 1.6, unmodified |

Exact hashes are in `toolchains.lock.json`. A lock file of your own
([`mojobpf lock`](install.md#lockfile-for-your-machine)) records your tools
and does not widen what is tested.

## Other architectures

An AArch64 guest kernel (6.12) has run objects built on x86-64 with the same
results, for XDP, array and per-CPU maps, a tracepoint and a ring buffer
(`tests/kernel/test_arch_portability.py`, pinned in
`ci/kernels.arm64.lock.json`). This is not part of the tests that run for
each change. `bpfeb` (big-endian BPF) is a separate project and is not
covered. Build hosts other than x86-64 need their own runs.

Mojo 1.0.0 was tried once as an investigational combination
(`ci/toolchains.investigational.lock.json`). It cannot read the SDK and is
not supported.

## Test another kernel yourself

To load one object in another kernel, in a virtual machine:

```bash
mojobpf verify --kernel --object out/protocol_counter.bpf.o --release v6.12
```

`--release` takes an installed release or a kernel that virtme-ng can
download from Ubuntu. To run the program and look at its maps, write a script
and start it with `vng --run`, as in
[step 8 of the quickstart](quickstart.md#8-run-it-and-count-packets). A
kernel is not supported until the project's tests pass on it.
