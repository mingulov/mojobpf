<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF maintenance policy (v1.0 line)

This policy takes effect with the v1.0 readiness decision.
It governs the maintained line starting at the anchor commit;
the 0.2.0 release documents stay untouched as release
snapshots.

## Scope

The v1.0 line covers the eight target profiles
(`linux-bpfel-v3`, `-core`, `-hash`, `-lru`, `-net`, `-reserve`,
`-subprog`, `-uprobe`), the twelve supported helpers (IDs 1, 2,
3, 5, 8, 9, 14, 26, 130, 131, 132, 133), the five map kinds
(`array`, `percpu_array`, `ringbuf`, `hash`, `lru_hash`),
and the tracepoint, ring-buffer, and uprobe observers exactly
as `docs/compatibility.md` claims them. Everything that page
lists as a non-claim (AArch64 support beyond the portability
lane, uprobe outside x86-64, subprogram calls outside XDP,
CO-RE beyond the relocation probe, TCG timing as a performance
result) stays a non-claim until its own gate passes.

## Pin discipline

Toolchain, kernel-lane, and lock updates need a green CI run on
all five pinned x86-64 kernels (start the `kernel` workflow on the
branch) and a run of the portability lanes, which CI does not cover,
before promotion. Investigational lanes and pins never leak
into the release pins or the release documentation.

## Maintainer lockfile route (not user documentation)

Users pin with the single PATH-resolved recipe in
[installation](install.md#lockfile-for-your-machine).
Maintainers refreshing the reviewed locks use the inventory
probe plus `lock_refresh` generation from the source tree:

```bash
python3 tests/probes/toolchain_inventory.py --output /tmp/inventory.json
python3 tools/lock_refresh.py generate --kind toolchains \
    --inventory /tmp/inventory.json \
    --pixi-lock pixi.lock \
    --adapter-dir src/mojobpf/resources/adapter \
    --out toolchains.local.lock.json --report lock.report.json
```

The inventory exits nonzero naming what is missing when any of
`mojo`, `llc`, `bpftool`, `clang`, `llvm-config`, or `python3`
is absent or fails; generation then refuses rather than
inventing pins for a missing required tool, records omissions
of optional tools as limitations notes, and writes neither
output on failure. The generated lock carries status
`bootstrap`: builds match its pins like any lock, but it is not
a reviewed `release-approved` pin. Copy the lock together with
the `pixi.lock` beside it: the lock's distribution record binds
that sibling file, and a missing sibling fails the build
(`MBPF102`) instead of running unpinned.

## Compatibility

The SDK surface is additive-only across minor versions; every
addition carries its surface-minor pin and a compat-suite
control. Audit codes (`MBPF3xx`) and inspection codes
(`MBPF40x`) are stable identifiers: existing codes keep their
meaning, and the diagnostic catalog grows by addition. The
`docs/supported-subset.md` table is regenerated from the tree
(`tests/verifier/test_subset_doc.py --refresh`) whenever a
covered file changes.

## Re-proof cadence

Every pull request runs the host lanes, the quickstart and the gating
kernel suites on one kernel. Every push to `main` repeats them on all
five pinned x86-64 kernels. The suite for the installed package runs on
Linux 6.12 only; the corpus suite builds the same projects from the
checkout and runs them on every kernel.
Only a commit with such a green run can be
[released](https://github.com/mingulov/mojobpf/blob/main/RELEASING.md). The matrix refuses a dirty tree.

## Residuals

The deferred hygiene items stay tracked, not silent: guest
transcript archiving (in-memory stage logs are kept, not
bundled), fork-during-cleanup containment (needs cgroup or
freeze support), and PID-reuse identity (start-time identity
later). None affects a claimed behavior; each needs its own
proof before it closes.

## End of life and security

Privileged tests run only in disposable virtme-ng guests; the
project never loads or attaches BPF on a development host.
Helper access is never gained by changing an ELF license
declaration. Versions pin their toolchain and lane locks; a
lock update reaches users only with a new release.
