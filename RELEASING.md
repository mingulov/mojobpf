<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Releasing MojoBPF

A release is a commit on `main` that passed CI, with a signed tag. The
[release workflow](.github/workflows/release.yml) builds it and opens a
draft. The maintainer publishes the draft.

1. **Prepare a pull request.** Set the new version in `pyproject.toml`,
   `pixi.toml` and `src/mojobpf/__init__.py`. Find the tests and guides
   that name the old one with `git grep -nF <old version>`. Write
   `docs/release-notes-<version>.md` with the title `# MojoBPF <version>`,
   or `# MojoBPF <version> Beta` for a preview. Its links must be full
   URLs, because GitHub shows the text on the release page. A Beta, or a
   version like `1.2.0rc1`, becomes a pre-release.
2. **Merge it and wait for CI.** `main` takes only changes that passed the
   `ci` check. The run after the merge covers every host lane and the
   gating kernel suites on all five kernels; it takes about an hour.
3. **Rehearse.** This does everything except attest and create the draft:

   ```bash
   gh workflow run release.yml --ref main
   ```

4. **Tag the commit that you rehearsed** and push the tag:

   ```bash
   git fetch origin
   git -c gpg.format=ssh -c user.signingkey=~/.ssh/id_ed25519.pub \
       tag -s vX.Y.Z -m "MojoBPF X.Y.Z" <commit>
   git push origin vX.Y.Z
   ```

   The key must be in `docs/allowed_signers` on `main`. Its fingerprint is
   `SHA256:4SdMsG72+xOBHpyoHX9GDELA30Q9ulAlcRhBlDv/djo`.
5. **Verify the draft** with the commands in
   [Verify a release](docs/install.md#verify-a-release), and read the notes.
6. **Publish it** by hand on the releases page. Uploading to PyPI is a
   separate decision.

## When the workflow stops

The message names every problem and what to do. In short:

* **CI is still running, or failed for an outside reason:** wait or re-run
  it, then re-run the failed release job.
* **CI has no run for the commit, or a cancelled one:** `main` tests the
  last commit of each push, and drops a waiting run when a newer commit
  arrives. Release a commit that was tested.
* **The kernel report is missing or expired:** re-run all jobs of that CI
  run. GitHub allows this for 30 days, and keeps the report for 90.
* **The tag, a version or the notes are wrong:** never move a pushed tag.
  Fix `main` and use the next version.
* **A draft exists already:** delete it if it was never published, then
  re-run the `draft` job.
* **GitHub refuses to create the draft:** this can happen when workflow
  files on `main` changed after the tagged commit. Get the files with
  `gh run download <run> --name release` and create the draft with the
  command at the end of the workflow.

## After publishing

Tags and published files never change. Correct a wrong claim with a dated
note in the release notes, and a broken package with a new version. If the
signing key leaks, remove it from `docs/allowed_signers` first, then
announce which releases it signed.

## What this does not prove

* The attestation says which workflow run built the files, from which
  commit. It does not say that the code is correct or safe.
* CI covers the kernels and suites in the attached report, and no others.
  It runs on GitHub's machines, with QEMU as Ubuntu ships it.
* CI does not run the arm64 tests or the suites that
  `ci/run_vm_tests.py` lists as not gating.
* The rebuild shows that the source archive is complete. It uses the same
  machine and tools, so it is no independent build.
* One person writes, tags and publishes. Whoever holds that GitHub account
  could change the workflow; only the signed tag needs the key as well.
