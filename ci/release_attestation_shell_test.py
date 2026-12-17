# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Explicit offline shell integration; run with pytest ci/release_attestation_shell_test.py.

These use only synthetic local Git/GitHub executables. They are kept out of
the canonical unit lane, whose subprocess guard is intentionally unchanged.
"""
import importlib.util
import json
from pathlib import Path
from zipfile import ZipFile

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "release_fixtures", ROOT / "tests/unit/test_release_attestation.py"
)
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
release = fixtures.release
COMMIT = fixtures.COMMIT
HASH = fixtures.HASH
PROFILE = fixtures.PROFILE
VERSION = fixtures.VERSION
good_board = fixtures.good_board


@pytest.mark.parametrize(("mode", "expected_verifications", "expected_write"), [
    ("good", 7, True), ("reject-one", 3, False), ("existing-draft", 7, False),
    ("wrong-digest", 0, False), ("retagged", 0, False), ("wrong-event", 0, False),
    ("main-moved", 0, False),
])
def test_promotion_last_side_effect_is_behind_all_checks(
    tmp_path, mode, expected_verifications, expected_write,
):
    import os
    import subprocess
    import sys

    root = ROOT
    (tmp_path / "docs").mkdir()
    (tmp_path / "ci").symlink_to(root / "ci", target_is_directory=True)
    (tmp_path / "docs/allowed_signers").write_bytes((root / "docs/allowed_signers").read_bytes())
    (tmp_path / f"docs/release-notes-{VERSION}.md").write_text("offline fixture")
    binaries = tmp_path / "bin"
    binaries.mkdir()
    artifact_dir = tmp_path / "verified-source"
    artifact_dir.mkdir()
    for name in release.asset_names(VERSION, checksums=False):
        (artifact_dir / name).write_text(name)
    entries = [artifact_dir / name for name in release.asset_names(VERSION, checksums=False)]
    (artifact_dir / "SHA256SUMS").write_text(release.manifest(entries))
    real_assets = release.checked_assets(VERSION, artifact_dir)
    archive = tmp_path / "fixture.zip"
    with ZipFile(archive, "w") as zipped:
        for path in real_assets:
            zipped.write(path, path.name)
    raw_hash = release.digest(archive)
    (tmp_path / "artifact-metadata.json").write_text(json.dumps({
        "id": 91, "name": "release-assets-57-2", "expired": False,
        "digest": f"sha256:{raw_hash}", "size_in_bytes": archive.stat().st_size,
        "workflow_run": {"id": 57, "head_sha": COMMIT,
                         "repository_id": 9, "head_repository_id": 9},
    }))
    (tmp_path / "draft-fixture.json").write_text(json.dumps({
        "tag_name": f"v{VERSION}", "draft": True,
        "assets": [{"name": p.name, "state": "uploaded", "size": p.stat().st_size,
                    "digest": f"sha256:{release.digest(p)}"} for p in real_assets],
    }))
    mock = r'''
import os, sys
from pathlib import Path
cwd, argv = Path.cwd(), sys.argv[1:]
mode = os.environ["TEST_MODE"]
commit = os.environ["ADMITTED_COMMIT"]
oid = os.environ["ADMITTED_TAG_OID"]
ref = os.environ["GITHUB_REF"]
if Path(sys.argv[0]).name == "git":
    if argv[0] == "rev-parse":
        print(oid if argv[-1].endswith("^{tag}") else commit)
    elif argv[0] == "ls-remote":
        if argv[-1] == "HEAD":
            print("ref: refs/heads/main\tHEAD\n" + ("d"*40 if mode == "main-moved" else commit) + "\tHEAD")
        else:
            print(("d"*40 if mode == "retagged" else oid) + "\t" + ref)
    elif argv[0] != "merge-base" and "verify-tag" not in argv:
        sys.exit("unexpected git command")
elif argv[:2] == ["attestation", "verify"]:
    file = Path(argv[2])
    assert file.read_bytes() == (cwd / "verified-source" / file.name).read_bytes()
    assert argv[3:] == [
        "--repo", "mingulov/mojobpf",
        "--signer-workflow", "mingulov/mojobpf/.github/workflows/release.yml",
        "--signer-digest", commit, "--source-ref", ref, "--source-digest", commit,
        "--deny-self-hosted-runners", "--predicate-type", "https://slsa.dev/provenance/v1",
        "--format", "json", "--jq",
        'any(.[]; .verificationResult.signature.certificate.runInvocationURI == '
        '"https://github.com/mingulov/mojobpf/actions/runs/57/attempts/2")',
    ]
    with (cwd / "verifications").open("a") as out:
        print(file.name, file=out)
    if mode == "reject-one" and file.name.endswith(".cyclonedx.json"):
        sys.exit(1)
    print("true")
elif argv[0] == "api":
    if argv[5].endswith("/91/zip"):
        sys.stdout.buffer.write((cwd / "fixture.zip").read_bytes())
    elif argv[5].endswith("/artifacts/91"):
        print((cwd / "artifact-metadata.json").read_text())
    elif argv[5].endswith("/releases/19"):
        assert (cwd / "created").is_file()
        print((cwd / "draft-fixture.json").read_text())
    elif argv[5].endswith("/releases?per_page=100"):
        if mode == "existing-draft" or (cwd / "created").is_file():
            print(19)
    else:
        sys.exit("unexpected gh api endpoint")
elif argv[:2] == ["release", "create"]:
    assets = (cwd / "verifications").read_text().splitlines()
    assert {Path(path).name for path in argv[3:10]} == set(assets)
    assert "--verify-tag" in argv and "--draft" in argv
    assert "--clobber" not in argv
    (cwd / "created").write_text("local mock; no remote write")
else:
    sys.exit("unexpected mock CLI invocation")
'''
    for name in ("gh", "git"):
        binary = binaries / name
        binary.write_text(f"#!{sys.executable}\n" + mock)
        binary.chmod(0o700)
    env = {
        "PATH": f"{binaries}:/usr/bin:/bin", "HOME": str(tmp_path),
        "TEST_MODE": mode, "RUNNER_TEMP": str(tmp_path),
        "GITHUB_REPOSITORY": release.REPO,
        "GITHUB_EVENT_NAME": "pull_request" if mode == "wrong-event" else "push",
        "GITHUB_ACTOR": "mingulov", "GITHUB_TRIGGERING_ACTOR": "mingulov",
        "GITHUB_REF": f"refs/tags/v{VERSION}", "GITHUB_SHA": COMMIT,
        "GITHUB_RUN_ID": "57", "GITHUB_RUN_ATTEMPT": "2", "REVIEWED_COMMIT": COMMIT,
        "ADMITTED_COMMIT": COMMIT, "ADMITTED_TAG_OID": "e" * 40,
        "RELEASE_ARTIFACT_ID": "91",
        "RELEASE_ARTIFACT_DIGEST": PROFILE if mode == "wrong-digest" else raw_hash,
    }
    result = subprocess.run(
        ["/bin/bash", "ci/release_attestation.sh", "draft"],
        env=env, cwd=tmp_path, text=True, capture_output=True, timeout=10,
    )
    assert (result.returncode == 0) == expected_write, result.stderr
    assert (tmp_path / "created").exists() == expected_write
    log = tmp_path / "verifications"
    observed = log.read_text().splitlines() if log.exists() else []
    assert observed == list(release.asset_names(VERSION))[:expected_verifications]
