# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Pure release checks: no signatures, deployments, or runner execution."""
import copy
import importlib.util
import json
import re
import stat
from pathlib import Path
from zipfile import ZipFile, ZipInfo

import pytest

SPEC = importlib.util.spec_from_file_location(
    "release_attestation", Path(__file__).resolve().parents[2] / "ci/release_attestation.py"
)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)

COMMIT = "a" * 40
HASH = "b" * 64
PROFILE = "c" * 64
VERSION = "1.0.3"
SELECTOR = (57, 2, 91, HASH, PROFILE)


def test_select_exactly_one_authenticated_trailer():
    line = f"MojoBPF\n\nQualification-v1: 57 2 91 {HASH} {PROFILE}\n"
    assert release.pointer(line) == SELECTOR
    for bad in (line + line, line.replace(" 57 ", " 057 "),
                line.replace(" 91 ", " 0 "), line.replace(HASH, "url"),
                line.rstrip() + " extra", line + "\nQualification-v1: malformed"):
        with pytest.raises(release.Refusal):
            release.pointer(bad)


def test_strict_envelope_and_selected_producer():
    run = {
        "id": 57, "run_attempt": 2, "event": "workflow_dispatch",
        "status": "completed", "conclusion": "success",
        "path": release.QUALIFICATION_WORKFLOW,
        "head_branch": release.QUALIFICATION_REF.removeprefix("refs/heads/"),
        "head_sha": COMMIT, "actor": {"login": "mingulov"},
        "triggering_actor": {"login": "mingulov"},
        "repository": {"id": 9, "full_name": release.REPO},
        "head_repository": {"id": 9, "full_name": release.REPO},
    }
    artifact = {
        "id": 91, "name": "release-qualification-57-2", "expired": False,
        "digest": "sha256:" + HASH, "size_in_bytes": 100,
        "workflow_run": {"id": 57, "head_sha": COMMIT,
                         "repository_id": 9, "head_repository_id": 9},
    }
    release.qualification_run(run, SELECTOR, COMMIT)
    assert release.artifact_size(artifact, 91, HASH, 57, COMMIT,
                                 "release-qualification-57-2", 9) == 100
    for field, value in (("actor", {"login": "somebody"}), ("run_attempt", 1),
                         ("head_sha", "d" * 40), ("event", "pull_request"),
                         ("conclusion", "failure"), ("path", ".github/workflows/other.yml"),
                         ("triggering_actor", {"login": "somebody"})):
        with pytest.raises(release.Refusal):
            release.qualification_run({**run, field: value}, SELECTOR, COMMIT)
    for field, value in (("expired", True), ("digest", "sha256:" + PROFILE),
                         ("id", 1), ("size_in_bytes", release.ARCHIVE_LIMIT + 1),
                         ("workflow_run", {**artifact["workflow_run"], "id": 58})):
        with pytest.raises(release.Refusal):
            release.artifact_size({**artifact, field: value}, 91, HASH, 57,
                                  COMMIT, "release-qualification-57-2", 9)


def _beta_run(path, **overrides):
    run = {
        "id": 71, "event": "push", "status": "completed",
        "conclusion": "success", "path": path,
        "head_branch": release.BETA_BRANCH, "head_sha": COMMIT,
        "repository": {"id": 9, "full_name": release.REPO},
        "head_repository": {"id": 9, "full_name": release.REPO},
    }
    run.update(overrides)
    return run


def _beta_response(runs):
    return {"total_count": len(runs), "workflow_runs": runs}


def test_beta_pointer_selects_exactly_one_commit():
    line = f"MojoBPF\n\nBeta-Host-Lanes-v1: {COMMIT}\n"
    assert release.beta_pointer(line) == COMMIT
    for bad in (line + line, line.replace(COMMIT, COMMIT[:39]),
                line.replace(COMMIT, "xyz"), line.rstrip() + " extra",
                line + "\nBeta-Host-Lanes-v1: malformed",
                "MojoBPF\n\nno selector here\n"):
        with pytest.raises(release.Refusal):
            release.beta_pointer(bad)


def test_beta_scope_requires_all_green_main_runs():
    runs = [_beta_run(path) for path in release.BETA_WORKFLOWS]
    release.beta_scope(_beta_response(runs), COMMIT)
    release.beta_scope(_beta_response(runs + [_beta_run(".github/workflows/other.yml")]), COMMIT)
    with pytest.raises(release.Refusal):
        release.beta_scope(_beta_response(runs[:-1]), COMMIT)
    for field, value in (("event", "pull_request"), ("event", "workflow_dispatch"),
                         ("head_branch", "feature"), ("head_sha", "d" * 40),
                         ("status", "in_progress"), ("conclusion", "failure"),
                         ("conclusion", "cancelled"),
                         ("repository", {"id": 9, "full_name": "somebody/mojobpf"}),
                         ("head_repository", {"id": 10, "full_name": release.REPO})):
        bad = [_beta_run(path) if path != release.BETA_WORKFLOWS[0]
               else _beta_run(path, **{field: value})
               for path in release.BETA_WORKFLOWS]
        with pytest.raises(release.Refusal):
            release.beta_scope(_beta_response(bad), COMMIT)
    with pytest.raises(release.Refusal):
        release.beta_scope({"workflow_runs": {}}, COMMIT)
    with pytest.raises(release.Refusal):
        release.beta_scope(_beta_response(runs), "d" * 40)


def test_beta_notes_require_exact_scope_title():
    release.beta_notes(f"# MojoBPF {VERSION} Beta\n\nBody.\n", VERSION)
    release.beta_notes(
        f"<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->\n\n"
        f"# MojoBPF {VERSION} Beta\n\nBody.\n",
        VERSION,
    )
    for bad in (f"# MojoBPF {VERSION} Beta candidate (not released)\n",
                f"# MojoBPF {VERSION}\n", "# MojoBPF 9.9.9 Beta\n", "",
                f"# MojoBPF {VERSION} Beta\n".replace("# ", "## ")):
        with pytest.raises(release.Refusal):
            release.beta_notes(bad, VERSION)
    with pytest.raises(release.Refusal):
        release.beta_notes(f"# MojoBPF {VERSION} Beta\n", "not-a-version")


def test_flat_zip_extraction_checks_transport_before_use(tmp_path):
    archive = tmp_path / "input.zip"
    with ZipFile(archive, "w") as file:
        file.writestr("a.txt", "a")
        file.writestr("b.txt", "b")
    actual = release.digest(archive)
    with pytest.raises(release.Refusal):
        release.extract_zip(archive, tmp_path / "wrong-digest", {"a.txt", "b.txt"},
                            PROFILE, archive.stat().st_size)
    assert not (tmp_path / "wrong-digest").exists()
    release.extract_zip(archive, tmp_path / "ok", {"a.txt", "b.txt"},
                        actual, archive.stat().st_size)
    assert (tmp_path / "ok/a.txt").read_text() == "a"

    for filename, mode in (("../a.txt", stat.S_IFREG),
                           ("nested/a.txt", stat.S_IFREG),
                           ("a.txt", stat.S_IFLNK)):
        with ZipFile(archive, "w") as file:
            item = ZipInfo(filename)
            item.create_system = 3
            item.external_attr = (mode | 0o600) << 16
            file.writestr(item, "a")
        with pytest.raises(release.Refusal):
            release.extract_zip(archive, tmp_path / "bad-path", {"a.txt"},
                                release.digest(archive), archive.stat().st_size)
        assert not (tmp_path / "bad-path").exists()


def test_stage_exact_flat_assets_and_detect_mutation(tmp_path):
    dist, docs, staged = (tmp_path / name for name in ("dist", "docs", "staged"))
    for directory in (dist, docs):
        directory.mkdir()
    for name in release.asset_names(VERSION, checksums=False):
        root = docs if name.endswith(".md") else dist
        (root / name).write_bytes(name.encode())
    release.stage(VERSION, dist, docs, staged)
    assert release.checked_assets(VERSION, staged) == [
        staged / name for name in release.asset_names(VERSION)
    ]
    for line in (staged / "SHA256SUMS").read_bytes().decode("ascii").splitlines():
        digest, name = line.split("  ")
        assert re.fullmatch(r"[0-9a-f]{64}", digest) and "/" not in name, line
    manifest = staged / "SHA256SUMS"
    expected = manifest.read_bytes()
    manifest.write_bytes(expected + expected.splitlines(keepends=True)[0])
    with pytest.raises(release.Refusal):
        release.checked_assets(VERSION, staged)
    manifest.write_bytes(expected)
    wheel = staged / release.asset_names(VERSION)[0]
    wheel.write_bytes(b"not the verified wheel")
    with pytest.raises(release.Refusal):
        release.checked_assets(VERSION, staged)
    wheel.write_bytes(wheel.name.encode())
    (staged / "unexpected.txt").touch()
    with pytest.raises(release.Refusal):
        release.checked_assets(VERSION, staged)


def good_board():
    return {
        "tool": "run_vm_tests", "commit": COMMIT, "consumer_path": ["/test-sdk"],
        "runner": {"identity": "fixture"}, "python": {"sha256": HASH},
        "elapsed_secs": 14, "merged_from": [f"{i}.json" for i in range(5)],
        "scope": sorted(release.SUITES),
        "lanes": [{"id": lane, "accelerator": "kvm", "kernel_release": kernel,
                   "release": lane.removesuffix("-kvm")}
                  for lane, kernel in release.LANES.items()],
        "results": [
            {"lane": lane, "suite": suite, "commit": COMMIT, "outcome": "pass",
             "exit_code": 0, "verdict": "PASS", "passes": 1,
             "failures": 0, "envfailures": 0, "timed_out": False, "kill_residue": [],
             "release": lane.removesuffix("-kvm"), "run_id": "test-run",
             "plan_hash": HASH}
            for lane in release.LANES for suite in sorted(release.SUITES)
        ],
    }


def test_full_board_is_exact_not_just_a_count():
    board = good_board()
    release.check_board(board, COMMIT)
    for field, value in (("accelerator", "tcg"), ("kernel_release", "other")):
        bad = copy.deepcopy(board)
        bad["lanes"][0][field] = value
        with pytest.raises(release.Refusal):
            release.check_board(bad, COMMIT)
    for field, value in (("passes", 0), ("envfailures", 1), ("exit_code", False),
                         ("outcome", "skip"), ("kill_residue", ["fixture"]),
                         ("timed_out", True), ("commit", "d" * 40)):
        bad = copy.deepcopy(board)
        bad["results"][0][field] = value
        with pytest.raises(release.Refusal):
            release.check_board(bad, COMMIT)
    bad = copy.deepcopy(board)
    bad["results"][0] = bad["results"][1]
    with pytest.raises(release.Refusal):
        release.check_board(bad, COMMIT)
    bad = copy.deepcopy(board)
    bad["results"].pop()
    with pytest.raises(release.Refusal):
        release.check_board(bad, COMMIT)


QUICKSTART_KERNEL = "6.12.0-061200-generic"


def good_guest_checks():
    return {
        "kvm": {
            "observed_accelerator": "kvm",
            "exit_code": 0,
            "kernel_verified": True,
            "kernel_release": QUICKSTART_KERNEL,
            "load_verified": True,
            "unload_verified": True,
            "cleanup_verified": True,
            "packets_observed": 8,
            "packet_runs": [
                {"repeat": 3, "map": "mojobpf_map0", "value": 3},
                {"repeat": 5, "map": "mojobpf_map0", "value": 8},
            ],
        },
        "tcg": {
            "observed_accelerator": "tcg",
            "exit_code": 0,
            "kernel_verified": True,
            "kernel_release": QUICKSTART_KERNEL,
            "load_verified": True,
            "unload_verified": True,
            "cleanup_verified": True,
        },
    }


def write_qualification_files(directory, checks):
    data = {
        "matrix-report.json": good_board(),
        "host.json": {"schema": "mojobpf-host-qualification/v1", "commit": COMMIT,
                      "profile_sha256": PROFILE, "runner_environment": "github-hosted",
                      "lanes": {lane: {"task": f"test-{lane}", "exit_code": 0,
                                       "passed": 100, "failed": 0, "skipped": 0}
                                for lane in release.HOST_LANES}},
        "guest-quickstart.json": {
            "schema": "mojobpf-guest-quickstart/v1", "commit": COMMIT,
            "profile_sha256": PROFILE, "runner_environment": "github-hosted",
            "checks": checks,
        },
    }
    for source, value in data.items():
        (directory / source).write_text(json.dumps(value))
    envelope = {"schema": "mojobpf-release-qualification/v1", "commit": COMMIT,
                "run_id": 57, "run_attempt": 2, "profile_sha256": PROFILE,
                "protected_ref": True,
                "files": {name: release.digest(directory / name) for name in data}}
    (directory / "qualification.json").write_text(json.dumps(envelope))


def test_qualification_checks_all_components_after_outer_verification(tmp_path):
    data = {
        "matrix-report.json": good_board(),
        "host.json": {"schema": "mojobpf-host-qualification/v1", "commit": COMMIT,
                      "profile_sha256": PROFILE, "runner_environment": "github-hosted",
                      "lanes": {lane: {"task": f"test-{lane}", "exit_code": 0,
                                       "passed": 100, "failed": 0, "skipped": 0}
                                for lane in release.HOST_LANES}},
        "guest-quickstart.json": {
            "schema": "mojobpf-guest-quickstart/v1", "commit": COMMIT,
            "profile_sha256": PROFILE, "runner_environment": "github-hosted",
            "checks": good_guest_checks(),
        },
    }
    for source, value in data.items():
        (tmp_path / source).write_text(json.dumps(value))
    envelope = {"schema": "mojobpf-release-qualification/v1", "commit": COMMIT,
                "run_id": 57, "run_attempt": 2, "profile_sha256": PROFILE,
                "protected_ref": True,
                "files": {name: release.digest(tmp_path / name) for name in data}}
    manifest = tmp_path / "qualification.json"
    manifest.write_text(json.dumps(envelope))
    release.qualification_files(tmp_path, SELECTOR, COMMIT)
    data["guest-quickstart.json"]["checks"]["kvm"]["observed_accelerator"] = "tcg"
    for update_digest in (False, True):
        raw = tmp_path / "guest-quickstart.json"
        raw.write_text(json.dumps(data["guest-quickstart.json"]))
        if update_digest:
            envelope["files"][raw.name] = release.digest(raw)
            manifest.write_text(json.dumps(envelope))
        with pytest.raises(release.Refusal):
            release.qualification_files(tmp_path, SELECTOR, COMMIT)


def test_tcg_quickstart_accepts_load_unload_without_packet_execution(tmp_path):
    write_qualification_files(tmp_path, good_guest_checks())
    release.qualification_files(tmp_path, SELECTOR, COMMIT)


def test_tcg_quickstart_rejects_packet_claims(tmp_path):
    for field, value in (("packets_observed", 1),
                         ("packet_runs", [{"repeat": 3, "map": "mojobpf_map0", "value": 3}])):
        checks = good_guest_checks()
        checks["tcg"][field] = value
        write_qualification_files(tmp_path, checks)
        with pytest.raises(release.Refusal):
            release.qualification_files(tmp_path, SELECTOR, COMMIT)


def test_kvm_quickstart_requires_exact_map_readings(tmp_path):
    good = [
        {"repeat": 3, "map": "mojobpf_map0", "value": 3},
        {"repeat": 5, "map": "mojobpf_map0", "value": 8},
    ]
    bad_runs = [
        [{"repeat": 8, "map": "mojobpf_map0", "value": 8}],
        [{"repeat": 3, "map": "mojobpf_map0", "value": 3}],
        [{"repeat": 3, "map": "mojobpf_map0", "value": 3},
         {"repeat": 5, "map": "mojobpf_map0", "value": 7}],
        [{"repeat": 3, "map": "mojobpf_map0", "value": 2},
         {"repeat": 5, "map": "mojobpf_map0", "value": 8}],
        [{"repeat": 4, "map": "mojobpf_map0", "value": 3},
         {"repeat": 5, "map": "mojobpf_map0", "value": 8}],
        [{"repeat": "3", "map": "mojobpf_map0", "value": 3},
         {"repeat": 5, "map": "mojobpf_map0", "value": 8}],
        [{"repeat": 3, "map": "mojobpf_map0", "value": "3"},
         {"repeat": 5, "map": "mojobpf_map0", "value": 8}],
        [{"repeat": 3, "map": "mojobpf_map0", "value": True},
         {"repeat": 5, "map": "mojobpf_map0", "value": 8}],
        [{"repeat": 3, "map": "mojobpf_map0", "value": 3},
         {"repeat": 5, "map": "other_map", "value": 8}],
        [{"repeat": 3, "map": "mojobpf_map0", "value": 3},
         {"repeat": 5, "map": "mojobpf_map0"}],
        [{"repeat": 3, "map": "mojobpf_map0", "value": 3},
         {"repeat": 5, "map": "mojobpf_map0", "value": 8},
         {"repeat": 1, "map": "mojobpf_map0", "value": 9}],
        "not-a-list",
    ]
    for runs in bad_runs:
        checks = good_guest_checks()
        checks["kvm"]["packet_runs"] = runs
        write_qualification_files(tmp_path, checks)
        with pytest.raises(release.Refusal):
            release.qualification_files(tmp_path, SELECTOR, COMMIT)
    checks = good_guest_checks()
    checks["kvm"]["packet_runs"] = good
    write_qualification_files(tmp_path, checks)
    release.qualification_files(tmp_path, SELECTOR, COMMIT)


def test_kvm_quickstart_requires_positive_packet_count(tmp_path):
    for packets in (0, -1, "8", True, None):
        checks = good_guest_checks()
        checks["kvm"]["packets_observed"] = packets
        write_qualification_files(tmp_path, checks)
        with pytest.raises(release.Refusal):
            release.qualification_files(tmp_path, SELECTOR, COMMIT)
    checks = good_guest_checks()
    del checks["kvm"]["packet_runs"]
    write_qualification_files(tmp_path, checks)
    with pytest.raises(release.Refusal):
        release.qualification_files(tmp_path, SELECTOR, COMMIT)


def test_guest_quickstart_requires_per_mode_identity_and_lifecycle(tmp_path):
    for mode in ("kvm", "tcg"):
        for field, value in (("observed_accelerator", None),
                             ("exit_code", 1),
                             ("exit_code", "0"),
                             ("kernel_verified", False),
                             ("kernel_release", "6.6.0-060600-generic"),
                             ("kernel_release", None),
                             ("load_verified", False),
                             ("unload_verified", False),
                             ("cleanup_verified", False)):
            checks = good_guest_checks()
            checks[mode][field] = value
            write_qualification_files(tmp_path, checks)
            with pytest.raises(release.Refusal):
                release.qualification_files(tmp_path, SELECTOR, COMMIT)
        for field in ("kernel_release", "load_verified", "unload_verified",
                      "cleanup_verified"):
            checks = good_guest_checks()
            del checks[mode][field]
            write_qualification_files(tmp_path, checks)
            with pytest.raises(release.Refusal):
                release.qualification_files(tmp_path, SELECTOR, COMMIT)


def test_guest_quickstart_rejects_swapped_modes(tmp_path):
    for mode, claimed in (("kvm", "tcg"), ("tcg", "kvm")):
        checks = good_guest_checks()
        checks[mode]["observed_accelerator"] = claimed
        write_qualification_files(tmp_path, checks)
        with pytest.raises(release.Refusal):
            release.qualification_files(tmp_path, SELECTOR, COMMIT)


@pytest.mark.parametrize("beta", [False, True])
def test_final_draft_has_exact_server_reported_assets(tmp_path, beta):
    names = release.asset_names(VERSION)
    for name in names[:-1]:
        (tmp_path / name).write_text(name)
    (tmp_path / "SHA256SUMS").write_text(release.manifest(
        [tmp_path / name for name in names[:-1]]))
    metadata = {"tag_name": f"v{VERSION}", "draft": True, "prerelease": beta, "assets": [
        {"name": name, "state": "uploaded", "digest": f"sha256:{release.digest(tmp_path / name)}",
         "size": (tmp_path / name).stat().st_size}
        for name in names
    ]}
    release.draft_record(VERSION, tmp_path, metadata, prerelease=beta)
    for field, value in (("digest", "sha256:" + HASH), ("state", "starter"),
                         ("size", -1), ("name", "unexpected")):
        bad = copy.deepcopy(metadata)
        bad["assets"][0][field] = value
        with pytest.raises(release.Refusal):
            release.draft_record(VERSION, tmp_path, bad, prerelease=beta)
    with pytest.raises(release.Refusal):
        release.draft_record(VERSION, tmp_path, {**metadata, "draft": False}, prerelease=beta)
    with pytest.raises(release.Refusal):
        release.draft_record(VERSION, tmp_path, metadata, prerelease=not beta)


def test_protected_publication_policy_requires_one_exact_owner_approval():
    owner = 1794540
    env = {
        "id": 77, "name": "mojobpf-release-production",
        "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
        "protection_rules": [
            {"type": "required_reviewers", "prevent_self_review": False,
             "reviewers": [{"type": "User", "reviewer": {"id": owner, "login": "mingulov"}}]},
        ],
    }
    policies = {"total_count": 1, "branch_policies": [{"name": f"v{VERSION}", "type": "tag"}]}
    approval = {"state": "approved", "user": {"login": "mingulov", "id": owner},
                "environments": [{"id": 77, "name": env["name"]}]}
    assert release.protected_publish(env, policies, f"v{VERSION}") == 77
    release.owner_approval([approval], 77)
    for bad in ([], [{**approval, "state": "rejected"}],
                [{**approval, "user": {"login": "other", "id": owner + 1}}],
                [{**approval, "environments": [{"id": 78, "name": env["name"]}]}],
                [approval, {**approval, "state": "rejected"}]):
        with pytest.raises(release.Refusal):
            release.owner_approval(bad, 77)
    for bad in ({"total_count": 0, "branch_policies": []},
                {"total_count": 1, "branch_policies": [{"name": "v*", "type": "tag"}]},
                {"total_count": 1, "branch_policies": [{"name": f"v{VERSION}", "type": "branch"}]}):
        with pytest.raises(release.Refusal):
            release.protected_publish(env, bad, f"v{VERSION}")
    with pytest.raises(release.Refusal):
        release.protected_publish({**env, "protection_rules": []}, policies, f"v{VERSION}")


@pytest.mark.parametrize("beta", [False, True])
def test_draft_metadata_rejects_reentry_and_unsealed_asset(beta):
    version = VERSION
    rows = [{"id": i, "name": name, "size": i + 10, "digest": f"sha256:{HASH}",
             "state": "uploaded"} for i, name in enumerate(release.asset_names(version), start=1)]
    draft = {"id": 9, "draft": True, "prerelease": beta, "immutable": False,
             "tag_name": f"v{version}", "assets": rows, "author": {"login": "github-actions[bot]"}}
    assert len(release.publication_snapshot(draft, 9, version, published=False, prerelease=beta)) == 7
    for tweak in ({"id": 19}, {"draft": False}, {"prerelease": not beta}, {"tag_name": "other"},
                  {"author": {"login": "mingulov"}}, {"assets": rows[:-1]}):
        with pytest.raises(release.Refusal):
            release.publication_snapshot({**draft, **tweak}, 9, version, published=False, prerelease=beta)
    with pytest.raises(release.Refusal):
        release.publication_snapshot({**draft, "draft": False}, 9, version, published=True, prerelease=beta)
    assert (release.publication_snapshot({**draft, "draft": False, "immutable": True},
                                         9, version, published=True, prerelease=beta)
            == release.publication_snapshot(draft, 9, version, published=False, prerelease=beta))
