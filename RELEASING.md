<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Releasing MojoBPF

Cutting a release from candidate to published artifacts. Owner
commands (push, tag, publish) run only on explicit owner
direction; everything else below is executor work.

## 1. Candidate and version

The candidate is a clean tree at the qualified commit. Bump the
version in exactly three sites (single-source refactors are out
of scope for a cut):

* `pyproject.toml` (`version =`),
* `src/mojobpf/__init__.py` (`__version__`),
* `pixi.toml` (`[workspace].version`).

Then update the version-coupled tests and transcripts in the
same commit: `tests/unit/test_sdk_surface.py`,
`tests/packaging/test_installed_build.py` (2 asserts), the five
consumer `tool_version` asserts, and the current release links
and examples in `README.md`, `docs/install.md` and
`docs/quickstart.md`. Refresh the transcripts from the new
build rather than relabelling old hashes. Add new versioned
records without changing old evidence, release notes, or
checksum rows. Update `tests/packaging/sdist-members.json`
for the new records and review wheel payload pins if membership
changes. `pixi.lock` carries no MojoBPF package version.

## 2. Gates

The candidate ships only with these receipts on it:

* Host lanes green via the pixi tasks on the candidate tree:
  `pixi run test-unit`, `test-compiler`, `test-package`,
  `test-smoke` (run lanes through the tasks, never the runner
  directly: the tasks provision the toolchain environment).
* Guest board green: `ci/run_vm_tests.py` per-lane runs plus
  the scoped `--merge` (`--expect-lanes`, `--expect-suites`,
  and `--expect-commit "$(git rev-parse HEAD)"` from the
  qualified checkout), exit 0, on a clean tree. Supply both
  scopes explicitly: omitting either flag is not an exact
  release-scope check. Write each merge to a new directory;
  consume its report only if that invocation returned 0.
* Evidence doc (`docs/evidence-<ver>.md`) with the board tally,
  toolchain versions, kernels, merged-report hash, and a rerun
  recipe; scope/claim sentences need their wording approvals.

## 3. Clean-clone build

From a clean clone (not the working checkout), in this order
(artifact builds pollute the tree with `src/*.egg-info`, which
breaks a later packaging run — tests first, artifacts after):

1. `pixi install --frozen` restores the locked Mojo
   environment. Provision the exact native tools separately;
   Pixi does not supply the release LLVM or bpftool binaries.
   Set up the canonical Python environment per
   [Run the test lanes](docs/install.md#run-the-test-lanes),
   then run the package lane against the clone.
2. `pip wheel . --no-index --no-deps --no-build-isolation -w dist`
   with `setuptools==80.10.2` as the build backend (the `WHEEL`
   file identifies it; the release workflow pins it by hash),
   `python3 setup.py -q sdist`, and the lowering build
   (`cmake -S compiler -B build/lower -DCMAKE_BUILD_TYPE=Release
   -DBUILD_TESTING=OFF && cmake --build build/lower -j$(nproc)`).
3. Fresh-venv offline wheel install, all examples via the CLI
   route plus `inspect` each (with `--profile` where the
   manifest names one), and the quickstart verbatim including
   the guest leg (`verify --kernel` on TCG + KVM, packet
   counting). The lockfile recipe must pin `bpftool` (spelling
   `version`); `MODULAR_HOME` must be exported.
4. Record the transcript, timings, container hashes, and the
   extracted-contents identity proof (`diff -r` across two
   wheel builds) in the release receipt.

## 4. Checksums

Regenerate the checksums record for the candidate artifacts:
per-file SHA-256 contents table of the wheel plus container
hashes. Label honestly: wheel containers vary per build
(zip metadata); only extracted contents are pinned. The
wheel-content diff vs the checksums table must be empty.

## 5. Tag

### Beta selector

A Beta ships host-lane evidence only: green first-party `push`
runs of the matrix orchestrator, the first-use build, and the
scorecard, all at exactly the tag commit on `main`. No guest
board is re-verified, so the notes must carry the exact
`# MojoBPF <version> Beta` title and claim no guest results.
The draft is marked a GitHub pre-release, and the beta consumes
the version tag (a later stable release takes a new version;
tags are never moved). Include exactly one line in the signed
annotation:

```text
Beta-Host-Lanes-v1: <full-commit-sha>
```

The commit must equal the tag commit. A tag carrying both a
beta and a qualification selector is refused. The guest-board
gate stays mandatory for stable releases.

### Qualification selector

Run the reviewed qualification workflow on the protected
`refs/heads/release/qualification` ref, at exactly the reviewed release
commit. Check the owner-dispatched successful run, protected ref,
explicitly approved hosted profile, exact 140 KVM cells, all four canonical
host lanes, and separate KVM/TCG quickstart. The TCG spot is not a KVM cell.
An observation-only run, old report, potential runner capability, or an
ordinary green PR does not qualify a release. If the protected producer
or any required evidence is unavailable, stop without tagging.

The qualification job uploads a flat `release-qualification-<run>-<attempt>`
Actions artifact and attests `qualification.json` using the same revision
as the run. Its schema `mojobpf-release-qualification/v1` binds `commit`,
`run_id`, `run_attempt`, `profile_sha256`, `protected_ref: true` and the
literal SHA-256 digests of `matrix-report.json`, `host.json`, and
`guest-quickstart.json`. The matrix is the original scoped merge output,
not a normalized summary or a VMM preflight. The host and quickstart
receipt schemas and checks are in `ci/release_attestation.py`. Attest only
after checking original outputs; no signing or release job can stand in
for qualifying the candidate.

Each guest-quickstart check (`tcg`, `kvm`) records the observed
accelerator, a zero exit, `kernel_verified`, the v6.12 guest kernel
release, and verified load, unload and cleanup. TCG carries no packet
fields: it only loads and unloads. KVM additionally records a positive
`packets_observed` count and the two same-map readings after three then
five runs, values 3 then 8. A single final count never qualifies.

The owner freezes `MOJOBPF_RELEASE_DRAFT_SHA` at the reviewed commit
and opts in with `MOJOBPF_RELEASE_DRAFT_OPT_IN=true` only after reviewing
the workflow and evidence. The signed annotated tag binds the exact
external qualification; it does not require a tracked file to include
the SHA-256 of evidence that itself names the source commit. Include
exactly one line in the annotation, replacing each placeholder:

```text
Qualification-v1: <run-id> <run-attempt> <artifact-id> <zip-sha256> <approved-profile-sha256>
```

The two digests are lowercase hex with no `sha256:` prefix. The artifact
must belong to that exact latest completed attempt and not be expired.
Keep the protected qualification ref at the reviewed commit until
admission and draft verification are complete.

The owner creates the SSH-signed tag and verifies it in a candidate
checkout (replace `vX.Y.Z` with the reviewed version). Signing uses
SSH (`gpg.format=ssh`) with the owner's key:

```bash
git config gpg.format ssh
git config user.signingkey ~/.ssh/id_ed25519.pub
git config gpg.ssh.allowedSignersFile ~/.config/mojobpf/allowed_signers
git tag -s vX.Y.Z -F /path/to/reviewed-tag-annotation.txt
git verify-tag vX.Y.Z
```

The committed `docs/allowed_signers` identifies the trusted maintainer
key; independently confirm its ED25519 fingerprint
`SHA256:4SdMsG72+xOBHpyoHX9GDELA30Q9ulAlcRhBlDv/djo`.
Tags are never moved. A wrong tag is superseded by a new patch release.

## 6. Publish (owner)

1. After separate release approval, push `main`, then the signed tag
   (no force-push; existing tags untouched). Keep the exact candidate
   at the live default branch tip until publication: GitHub's built-in
   token cannot create or update a release on a revision that changes
   workflow files relative to the current default branch.
2. GitHub Actions `.github/workflows/release.yml` checks the checkout,
   signed tag, reviewed commit, and exact attested release qualification.
   It then verifies package versions and wheel contents, rebuilds the wheel
   from the sdist, and attests all seven finalized assets. `SHA256SUMS`
   lists flat release-download names and is itself an attested subject.
3. A separate GitHub-hosted job checks the immutable Actions artifact ID,
   transfer digest and each asset's GitHub attestation before creating a
   draft. It cannot overwrite an existing release or draft. If creating
   the draft was interrupted, do not publish the partial draft or rerun to
   overwrite it. Resolve it with the owner first.
4. From a second machine/account, follow [Verify release provenance](docs/install.md#verify-release-provenance)
   and compare the quickstart result with the evidence record. Keep the draft
   and protected qualification ref frozen. The draft workflow summary records
   the draft ID, build run/attempt and digest of `SHA256SUMS`.
5. The owner independently enables **immutable releases**, prepares the
   `mojobpf-release-production` GitHub Environment with exactly the selected
   tag as its only deployment rule (rule type Tag), requires the owner as
   its sole reviewer, and disables bypass. Allow the owner to approve their
   own dispatch: the approval history, separate dispatch and reviewer action
   are each checked. Set protected environment variable
   `MOJOBPF_RELEASE_IMMUTABILITY_REVIEWED=true` only after verifying that
   immutable releases are enabled. Set repository variable
   `MOJOBPF_RELEASE_PUBLISH_SHA` to the reviewed commit and
   `MOJOBPF_RELEASE_PUBLISH_OPT_IN=true` only for this approved publication.
6. After explicit owner approval, dispatch `release-publish.yml` on the exact
   existing tag, selecting that draft ID, build run, build attempt and
   verified `SHA256SUMS` digest. Do not publish by hand. After the read-only
   preflight checks the exact Actions artifact and its attested
   payload without requiring access to the unpublished draft. Then approve
   the protected GitHub Environment for this run. The publishing job
   repeats those checks and byte-compares the existing draft assets with
   the attested build; it changes only
   `draft` to `false` on the approved draft. It never builds, uploads,
   creates a release/tag, or overwrites an edited draft. Do not edit a draft
   while the workflow runs: GitHub does not offer a conditional compare-and-
   swap for this update. The workflow verifies GitHub's returned immutable
   status and exact asset IDs/digests. If the write succeeds but its
   response or post-check fails, inspect the existing release; do not rerun
   or replace the assets automatically.
7. Disable both opt-ins after the cut. Post the announcement only after
   independent verification of the published assets.

PyPI upload happens only on a separate explicit owner decision.

## 7. Post-publish verification

[Verify release provenance](docs/install.md#verify-release-provenance)
authenticates the asset bytes, workflow and source revision. The
qualification and coverage claims are separate; inspect the evidence
record and its signed tag selector for the actual release gates.
The GitHub-generated “Source code” links are not the attested sdist.

## 8. Yank and errata

* A broken artifact is yanked (PyPI) or deleted (GitHub
  patch assets) with a dated errata note appended to the
  release notes (never rewritten history); the tag stays.
* A wrong claim is corrected by a new patch release with
  corrected notes; the old notes gain an errata pointer.
* A compromised signing key is revoked out-of-band; all
  assets signed with it are re-verified or yanked, and the
  runbook records the new key before the next cut.

## Historical tags

Observed 2026-11-24: the remote carries only `v1.0.0`
(at cdc9619, matching local). Local-only tags: `v0.1.0`,
`v0.2.0`, `v0.3.0a1`, `v1.0.0-rc1`, `v1.0.0-rc2`,
`g4-matrix-a6e640a`. Owner decision at publish time: push
them so their trees stay obtainable, or mark those releases
unobtainable-history in their notes. Never re-point a
published tag to new bits.
