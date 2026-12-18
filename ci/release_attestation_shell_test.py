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
    ("good", 7, True), ("beta", 7, True), ("reject-one", 3, False), ("existing-draft", 7, False),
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
        "tag_name": f"v{VERSION}", "draft": True, "prerelease": mode == "beta",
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
    elif argv[0] == "cat-file":
        assert argv == ["cat-file", "tag", oid]
        print("object " + commit + "\n\nFixture\n")
        print("Beta-Host-Lanes-v1: " + commit if mode == "beta" else "Qualification-v1: fixture")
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
    assert ("--prerelease" in argv) == (mode == "beta")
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


@pytest.mark.parametrize(("mode", "command", "should_succeed", "should_patch"), [
    ("preflight", "preflight", True, False),
    ("good", "publish", True, True),
    ("beta", "publish", True, True),
    ("beta-marked-stable", "publish", False, False),
    ("stable-marked-beta", "publish", False, False),
    ("wrong-approval", "publish", False, False),
    ("unprotected", "preflight", False, False),
    ("wrong-build-run", "publish", False, False),
    ("wrong-byte", "publish", False, False),
    ("reentry", "publish", False, False),
    ("no-immutability-review", "publish", False, False),
])
def test_publish_uses_existing_draft_and_single_owner_review(
    tmp_path, mode, command, should_succeed, should_patch,
):
    import subprocess
    import sys

    root = ROOT
    (tmp_path / "docs").mkdir()
    (tmp_path / "ci").symlink_to(root / "ci", target_is_directory=True)
    (tmp_path / "docs/allowed_signers").write_bytes((root / "docs/allowed_signers").read_bytes())
    binaries = tmp_path / "bin"
    binaries.mkdir()
    stored = tmp_path / "stored"
    stored.mkdir()
    for name in release.asset_names(VERSION, checksums=False):
        (stored / name).write_text(name)
    entries = [stored / name for name in release.asset_names(VERSION, checksums=False)]
    (stored / "SHA256SUMS").write_text(release.manifest(entries))
    assets = release.checked_assets(VERSION, stored)
    rows = [{"id": i, "name": asset.name, "size": asset.stat().st_size,
             "state": "uploaded", "digest": f"sha256:{release.digest(asset)}"}
            for i, asset in enumerate(assets, 101)]
    draft = {"id": 19, "tag_name": f"v{VERSION}", "draft": mode != "reentry",
             "prerelease": mode in ("beta", "stable-marked-beta"), "immutable": mode == "reentry",
             "author": {"login": "github-actions[bot]"}, "assets": rows}
    transfer = tmp_path / "transfer.zip"
    with ZipFile(transfer, "w") as z:
        for asset in assets:
            z.write(asset, asset.name)
    transfer_digest = release.digest(transfer)
    host = {"schema": "mojobpf-host-qualification/v1", "commit": COMMIT,
            "profile_sha256": PROFILE, "runner_environment": "github-hosted",
            "lanes": {lane: {"task": f"test-{lane}", "exit_code": 0, "passed": 20,
                             "skipped": 0, "failed": 0} for lane in release.HOST_LANES}}
    quick = {"schema": "mojobpf-guest-quickstart/v1", "commit": COMMIT,
             "profile_sha256": PROFILE, "runner_environment": "github-hosted",
             "checks": {
                 "kvm": {"exit_code": 0, "observed_accelerator": "kvm",
                         "kernel_verified": True,
                         "kernel_release": release.QUICKSTART_KERNEL_RELEASE,
                         "load_verified": True, "unload_verified": True,
                         "cleanup_verified": True, "packets_observed": 8,
                         "packet_runs": [
                             {"repeat": 3, "map": "mojobpf_map0", "value": 3},
                             {"repeat": 5, "map": "mojobpf_map0", "value": 8}]},
                 "tcg": {"exit_code": 0, "observed_accelerator": "tcg",
                         "kernel_verified": True,
                         "kernel_release": release.QUICKSTART_KERNEL_RELEASE,
                         "load_verified": True, "unload_verified": True,
                         "cleanup_verified": True}}}
    qualifications = {"matrix-report.json": good_board(), "host.json": host,
                      "guest-quickstart.json": quick}
    env_seed = {"schema": "mojobpf-release-qualification/v1", "commit": COMMIT,
                "run_id": 807, "run_attempt": 1, "profile_sha256": PROFILE,
                "protected_ref": True}
    archive = tmp_path / "qual.zip"
    with ZipFile(archive, "w") as z:
        hashes = {}
        for name, data in qualifications.items():
            raw = json.dumps(data).encode()
            z.writestr(name, raw)
            hashes[name] = release.hashlib.sha256(raw).hexdigest()
        z.writestr("qualification.json", json.dumps({**env_seed, "files": hashes}))
    owner = {"id": release.OWNER_ID, "login": "mingulov"}
    repo = {"id": 9, "full_name": release.REPO}
    run = {"status": "completed", "conclusion": "success", "actor": owner,
           "triggering_actor": owner, "repository": repo, "head_repository": repo,
           "head_sha": COMMIT}
    environment = {"id": 77, "name": release.PUBLISH_ENV,
                   "deployment_branch_policy": {"protected_branches": False,
                                                "custom_branch_policies": True},
                   "protection_rules": [] if mode == "unprotected" else [
                       {"type": "required_reviewers", "prevent_self_review": False,
                        "reviewers": [{"type": "User", "reviewer": owner}]},
                   ]}
    data = {
        "tag_message": f"Fixture\n\nQualification-v1: 807 1 91 {release.digest(archive)} {PROFILE}\n",
        "draft": draft,
        "environment": environment,
        "environment_policy": {"total_count": 1, "branch_policies": [
            {"type": "tag", "name": f"v{VERSION}"}]},
        "approval": [{"state": "rejected" if mode == "wrong-approval" else "approved",
                      "user": owner, "environments": [{"id": 77, "name": release.PUBLISH_ENV}]}],
        "qualification_run": {**run, "id": 807, "run_attempt": 1,
                              "event": "workflow_dispatch", "path": release.QUALIFICATION_WORKFLOW,
                              "head_branch": "release/qualification"},
        "build_run": {**run, "id": 57, "run_attempt": 2, "event": "push",
                      "path": release.RELEASE_WORKFLOW, "head_branch": f"v{VERSION}"},
        "build_artifact": {"id": 92, "expired": False, "name": "release-assets-57-2",
                           "size_in_bytes": transfer.stat().st_size,
                           "digest": "sha256:" + transfer_digest,
                           "workflow_run": {"id": 57, "head_sha": COMMIT,
                                            "repository_id": 9, "head_repository_id": 9}},
        "qualification_artifact": {"id": 91, "expired": False,
                                  "name": "release-qualification-807-1",
                                  "size_in_bytes": archive.stat().st_size,
                                  "digest": "sha256:" + release.digest(archive),
                                  "workflow_run": {"id": 807, "head_sha": COMMIT,
                                                   "repository_id": 9, "head_repository_id": 9}},
    }
    if mode.startswith("beta"):
        data["tag_message"] = f"Fixture\n\nBeta-Host-Lanes-v1: {COMMIT}\n"
        data["host_runs"] = fixtures._beta_response([
            fixtures._beta_run(path) for path in release.BETA_WORKFLOWS
        ])
        (tmp_path / f"docs/release-notes-{VERSION}.md").write_text(f"# MojoBPF {VERSION} Beta\n")
    (tmp_path / "fixture.json").write_text(json.dumps(data))
    mock = r'''
import json, os, sys
from pathlib import Path
here, argv = Path.cwd(), sys.argv[1:]
data = json.loads((here / "fixture.json").read_text())
mode, commit, tag = os.environ["TEST_MODE"], os.environ["REVIEWED_COMMIT"], os.environ["GITHUB_REF"]
if Path(sys.argv[0]).name == "git":
    if argv[0] == "rev-parse":
        print("e"*40 if argv[-1].endswith("^{tag}") else commit)
    elif argv[0] == "cat-file":
        assert argv == ["cat-file", "tag", "e"*40]
        print("object " + commit + "\n\n" + data["tag_message"], end="")
    elif argv[0] == "ls-remote":
        if argv[-1] == "HEAD":
            print("ref: refs/heads/main\tHEAD\n" + commit + "\tHEAD")
        else:
            print("e"*40 + "\t" + tag)
    elif argv[0] != "merge-base" and "verify-tag" not in argv:
        sys.exit("unexpected git command")
elif argv[:2] == ["attestation", "verify"]:
    path = Path(argv[2])
    qual = path.name == "qualification.json"
    expected = "/actions/runs/807/attempts/1" if qual else "/actions/runs/57/attempts/2"
    assert expected in argv[-1] and argv[-2] == "--jq"
    assert (argv[argv.index("--source-digest") + 1]) == commit
    assert (argv[argv.index("--source-ref") + 1]) == ("refs/heads/release/qualification" if qual else tag)
    print("false" if mode == "wrong-build-run" and not qual else "true")
elif argv[0] == "api":
    endpoint = next(a for a in argv if a.startswith("repos/mingulov/mojobpf/"))
    if "--method" in argv:
        assert endpoint.endswith("/releases/19")
        assert argv[argv.index("--method") + 1] == "PATCH"
        assert argv[argv.index("-F") + 1:] == ["draft=false"]
        assert mode in ("good", "beta")
        with (here / "patches").open("x") as out:
            print("local mock only", file=out)
        print(json.dumps({**data["draft"], "draft": False, "immutable": True}))
    elif endpoint.endswith("/releases/19"):
        assert mode != "preflight", "readonly preflight must not access draft credentials"
        print(json.dumps(data["draft"]))
    elif endpoint.endswith("/releases?per_page=100"):
        assert mode != "preflight", "readonly preflight must not require draft listing"
        print(19)
    elif "/releases/assets/" in endpoint:
        asset_id = int(endpoint.rsplit("/", 1)[-1])
        item = next(a for a in data["draft"]["assets"] if a["id"] == asset_id)
        raw = (here / "stored" / item["name"]).read_bytes()
        sys.stdout.buffer.write(b"X" + raw[1:] if mode == "wrong-byte" else raw)
    elif endpoint.endswith("/deployments"):
        sys.exit("unexpected deployments endpoint")
    elif endpoint.endswith("/mojobpf-release-production"):
        print(json.dumps(data["environment"]))
    elif endpoint.endswith("/deployment-branch-policies?per_page=100"):
        print(json.dumps(data["environment_policy"]))
    elif endpoint.endswith("/actions/runs/882/approvals"):
        print(json.dumps(data["approval"]))
    elif endpoint.endswith("/actions/runs?head_sha=" + commit + "&per_page=100"):
        print(json.dumps(data["host_runs"]))
    elif endpoint.endswith("/actions/runs/807"):
        print(json.dumps(data["qualification_run"]))
    elif endpoint.endswith("/actions/runs/57"):
        print(json.dumps(data["build_run"]))
    elif endpoint.endswith("/actions/runs/57/artifacts?name=release-assets-57-2"):
        print(92, data["build_artifact"]["digest"])
    elif endpoint.endswith("/actions/artifacts/92"):
        print(json.dumps(data["build_artifact"]))
    elif endpoint.endswith("/actions/artifacts/92/zip"):
        sys.stdout.buffer.write((here / "transfer.zip").read_bytes())
    elif endpoint.endswith("/actions/artifacts/91"):
        print(json.dumps(data["qualification_artifact"]))
    elif endpoint.endswith("/actions/artifacts/91/zip"):
        sys.stdout.buffer.write((here / "qual.zip").read_bytes())
    elif endpoint.endswith("/branches/release%2Fqualification"):
        print(commit)
    else:
        sys.exit("unexpected API endpoint")
else:
    sys.exit("unexpected mock invocation")
'''
    for name in ("gh", "git"):
        binary = binaries / name
        binary.write_text(f"#!{sys.executable}\n" + mock)
        binary.chmod(0o700)
    env = {
        "PATH": f"{binaries}:/usr/bin:/bin", "HOME": str(tmp_path),
        "TEST_MODE": mode, "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "outputs"),
        "GITHUB_REPOSITORY": release.REPO, "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_ACTOR": "mingulov", "GITHUB_TRIGGERING_ACTOR": "mingulov",
        "GITHUB_REF": f"refs/tags/v{VERSION}", "GITHUB_SHA": COMMIT,
        "GITHUB_RUN_ID": "882", "GITHUB_RUN_ATTEMPT": "1", "REVIEWED_COMMIT": COMMIT,
        "PUBLISH_OPT_IN": "true", "PREFLIGHT_ENVIRONMENT": "77",
        "PREFLIGHT_TRANSFER": f"92:{transfer_digest}", "PUBLISH_DRAFT_ID": "19",
        "PUBLISH_BUILD_RUN": "57", "PUBLISH_BUILD_ATTEMPT": "2",
        "PUBLISH_MANIFEST_SHA256": release.digest(stored / "SHA256SUMS"),
        "PUBLISH_IMMUTABILITY_REVIEWED": "false" if mode == "no-immutability-review" else "true",
    }
    result = subprocess.run(
        ["/bin/bash", "ci/release_attestation.sh", command], env=env,
        cwd=tmp_path, text=True, capture_output=True, timeout=15,
    )
    assert (result.returncode == 0) == should_succeed, result.stderr
    if mode in ("beta-marked-stable", "stable-marked-beta"):
        assert "the exact Actions-created draft" in result.stderr
    assert (tmp_path / "patches").exists() == should_patch
