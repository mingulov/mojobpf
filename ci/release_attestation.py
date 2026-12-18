# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Fail-closed local checks for the GitHub-hosted release pipeline.

Qualification data is not trustworthy from its shape alone. The caller must
verify its manifest's GitHub artifact attestation and signed tag pointer before
asking this module to interpret any qualification contents.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import stat
import sys
from pathlib import Path
from zipfile import BadZipFile, ZipFile

REPO = "mingulov/mojobpf"
OWNER_ID = 1794540
PUBLISH_ENV = "mojobpf-release-production"
RELEASE_WORKFLOW = ".github/workflows/release.yml"
QUALIFICATION_WORKFLOW = ".github/workflows/release-qualification.yml"
QUALIFICATION_REF = "refs/heads/release/qualification"
BETA_FIELD = "Beta-Host-Lanes-v1:"
BETA_BRANCH = "main"
BETA_WORKFLOWS = (
    ".github/workflows/vm-matrix.yml",
    ".github/workflows/quickstart.yml",
    ".github/workflows/scorecard.yml",
)
QUALIFICATION_FILES = {
    "qualification.json", "matrix-report.json", "host.json", "guest-quickstart.json"
}
ARCHIVE_LIMIT = 48 * 1024 * 1024
JSON_LIMIT = 8 * 1024 * 1024
SHA256 = r"[0-9a-f]{64}"
COMMIT_ID = r"[0-9a-f]{40}"
ID = r"[1-9][0-9]{0,17}"
VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
HOST_LANES = ("unit", "compiler", "package", "smoke")

# The guest quickstart runs the counter on the v6.12 guest in both modes.
# TCG only loads and unloads; only KVM executes packets and reads the map
# after three runs and five further runs, observing 3 then 8.
QUICKSTART_KERNEL_RELEASE = "6.12.0-061200-generic"
QUICKSTART_PACKET_RUNS = ((3, 3), (5, 8))

# This is the explicitly reviewed release slice, not all suites or any TCG
# cells. Changing it is a release-policy review, not runtime auto-detection.
LANES = {
    "v6.12-kvm": "6.12.0-061200-generic",
    "v6.6-kvm": "6.6.0-060600-generic",
    "v7.0.14-kvm": "7.0.14-070014-generic",
    "v7.2-kvm": "7.2.0-070200-generic",
    "v7.4-rc4-kvm": "7.4.0-070400rc4-generic",
}
SUITES = frozenset("""
    kernel-xdp kernel-isa-cpu kernel-map kernel-packet kernel-parse kernel-array
    kernel-percpu kernel-accounting kernel-generalized kernel-mojopercpu
    kernel-tracepoint kernel-events kernel-tracing-lifecycle verifier-subset
    verifier-licenses packaging-consumer packaging-hash-consumer
    packaging-reserve-consumer packaging-subprog-consumer packaging-uprobe-consumer
    kernel-core-layouts kernel-hash kernel-ringbuf kernel-subprog kernel-uprobe
    kernel-cleanup kernel-net kernel-lru
""".split())


class Refusal(ValueError):
    """The supplied release records do not satisfy the published policy."""


def need(condition, reason: str) -> None:
    if not condition:
        raise Refusal(reason)


def matches(pattern: str, value) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def integer(value, expected: int | None = None) -> bool:
    return type(value) is int and (value == expected if expected is not None else value > 0)


def parsed_json(path: Path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "duplicate JSON member")
            result[key] = value
        return result

    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= JSON_LIMIT,
         "JSON record missing, oversized or nonregular")
    with path.open(encoding="utf-8") as handle:
        return json.load(handle, object_pairs_hook=unique)


def document(path: Path) -> dict:
    return mapping(parsed_json(path), "expected JSON object")


def mapping(value, reason: str) -> dict:
    need(isinstance(value, dict), reason)
    return value


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def pointer(message: str) -> tuple[int, int, int, str, str]:
    field = "Qualification-v1:"
    occurrences = [line for line in message.splitlines() if line.startswith(field)]
    need(len(occurrences) == 1, "signed tag must select exactly one qualification")
    match = re.fullmatch(f"{field} ({ID}) ({ID}) ({ID}) ({SHA256}) ({SHA256})", occurrences[0])
    need(match, "invalid signed qualification selector")
    run, attempt, artifact, sha, profile = match.groups()
    return int(run), int(attempt), int(artifact), sha, profile


def qualification_run(run: dict, selection: tuple, commit: str) -> int:
    run_id, attempt, _, _, _ = selection
    repo = mapping(run.get("repository"), "qualification repository missing")
    head_repo = mapping(run.get("head_repository"), "qualification source repository missing")
    repo_id = repo.get("id")
    need(
        matches(COMMIT_ID, commit)
        and integer(run.get("id"), run_id) and integer(run.get("run_attempt"), attempt)
        and run.get("event") == "workflow_dispatch"
        and run.get("status") == "completed" and run.get("conclusion") == "success"
        and run.get("path") == QUALIFICATION_WORKFLOW
        and run.get("head_branch") == QUALIFICATION_REF.removeprefix("refs/heads/")
        and run.get("head_sha") == commit
        and integer(repo_id) and integer(head_repo.get("id"), repo_id)
        and repo.get("full_name") == head_repo.get("full_name") == REPO,
        "qualification run is not the selected successful first-party run at this commit",
    )
    for actor in ("actor", "triggering_actor"):
        need(mapping(run.get(actor), "qualification actor missing").get("login") == "mingulov",
             "qualification was not owner-dispatched")
    return repo_id


def beta_pointer(message: str) -> str:
    occurrences = [line for line in message.splitlines() if line.startswith(BETA_FIELD)]
    need(len(occurrences) == 1, "signed tag must select exactly one beta commit")
    match = re.fullmatch(f"{BETA_FIELD} ({COMMIT_ID})", occurrences[0])
    need(match, "invalid signed beta selector")
    return match.group(1)


def beta_scope(response: dict, commit: str) -> None:
    """Require green first-party main runs of the host lanes at the commit.

    Every required host workflow (matrix orchestrator, first-use
    build, scorecard) must show at least one completed successful
    push run at exactly this commit on main, from this repository
    only: no forks, no other branch, no other event. The guest
    board is NOT re-verified here -- a Beta ships host-lane
    evidence plus the scope declaration in its notes, never guest
    claims. ``response`` is the raw workflow-runs API document.
    """
    need(matches(COMMIT_ID, commit), "beta commit is not a commit id")
    runs = mapping(response, "beta workflow runs are not a document").get("workflow_runs")
    need(isinstance(runs, list), "beta workflow runs are not a list")
    for workflow in BETA_WORKFLOWS:
        found = False
        for run in runs:
            if not isinstance(run, dict) or run.get("path") != workflow:
                continue
            repo = run.get("repository")
            head_repo = run.get("head_repository")
            if (
                isinstance(repo, dict) and isinstance(head_repo, dict)
                and integer(repo.get("id")) and head_repo.get("id") == repo.get("id")
                and repo.get("full_name") == head_repo.get("full_name") == REPO
                and run.get("event") == "push" and run.get("head_branch") == BETA_BRANCH
                and run.get("head_sha") == commit
                and run.get("status") == "completed" and run.get("conclusion") == "success"
            ):
                found = True
                break
        need(found, "no green first-party main run of %s at this commit" % workflow)


def beta_notes(notes: str, version: str) -> None:
    """Require the exact Beta scope title on the published notes."""
    need(matches(VERSION, version), "beta version is not a version")
    title = next(
        (
            line
            for line in notes.splitlines()
            if line.strip() and not line.strip().startswith("<!--")
        ),
        "",
    )
    need(title == f"# MojoBPF {version} Beta",
         "beta release notes must carry the exact beta scope title")


def artifact_size(artifact: dict, artifact_id: int, sha: str, run_id: int,
                  commit: str, name: str, repo_id: int | None) -> int:
    run = mapping(artifact.get("workflow_run"), "artifact run identity missing")
    size = artifact.get("size_in_bytes")
    need(
        matches(SHA256, sha) and matches(COMMIT_ID, commit)
        and integer(artifact.get("id"), artifact_id) and artifact.get("name") == name
        and artifact.get("expired") is False and artifact.get("digest") == f"sha256:{sha}"
        and integer(size) and size <= ARCHIVE_LIMIT
        and integer(run.get("id"), run_id) and run.get("head_sha") == commit
        and integer(run.get("repository_id"))
        and integer(run.get("head_repository_id"), run["repository_id"])
        and (repo_id is None or run["repository_id"] == repo_id),
        "artifact is expired, oversized, unbound, or not the exact run/artifact digest",
    )
    return size


def extract_zip(source: Path, destination: Path, names: set[str], sha: str, size: int) -> None:
    need(integer(size) and size <= ARCHIVE_LIMIT
         and source.is_file() and not source.is_symlink() and source.stat().st_size == size
         and matches(SHA256, sha) and digest(source) == sha, "artifact ZIP size/digest mismatch")
    with ZipFile(source) as archive:
        members = archive.infolist()
        need(len(members) == len(names) and {member.filename for member in members} == names,
             "artifact ZIP does not have the exact unique flat file set")
        need(sum(member.file_size for member in members) <= ARCHIVE_LIMIT,
             "artifact uncompressed size exceeds limit")
        for member in members:
            mode = stat.S_IFMT(member.external_attr >> 16)
            need(member.orig_filename == member.filename and not member.is_dir()
                 and mode in (0, stat.S_IFREG) and not member.flag_bits & 1,
                 "artifact member is not a plain unencrypted file")
        destination.mkdir(mode=0o700)
        for member in members:
            with archive.open(member) as content, (destination / member.filename).open("xb") as out:
                shutil.copyfileobj(content, out, length=64 * 1024)


def asset_names(version: str, *, checksums: bool = True) -> tuple[str, ...]:
    need(matches(VERSION, version), "expected exact stable X.Y.Z version")
    names = (
        f"mojobpf-{version}-py3-none-any.whl", f"mojobpf-{version}.tar.gz",
        f"mojobpf-{version}.cyclonedx.json", f"mojobpf-{version}-sdist.cyclonedx.json",
        f"checksums-{version}.md", f"evidence-{version}.md",
    )
    return names + ("SHA256SUMS",) if checksums else names


def manifest(entries: list[Path]) -> str:
    return "".join(f"{digest(path)}  {path.name}\n" for path in sorted(entries))


def regular(path: Path) -> bool:
    return path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= ARCHIVE_LIMIT


def stage(version: str, dist: Path, docs: Path, destination: Path) -> None:
    sources = [(docs if name.endswith(".md") else dist) / name
               for name in asset_names(version, checksums=False)]
    need(all(regular(path) for path in sources), "missing or nonregular build asset")
    needed_dist = {path.name for path in sources if path.parent == dist}
    need({path.name for path in dist.iterdir()} == needed_dist, "unexpected distribution file")
    destination.mkdir(mode=0o700)
    for path in sources:
        shutil.copyfile(path, destination / path.name)
    (destination / "SHA256SUMS").write_text(
        manifest([destination / path.name for path in sources]), encoding="ascii", newline="\n"
    )
    checked_assets(version, destination)


def checked_assets(version: str, directory: Path) -> list[Path]:
    names = asset_names(version)
    need(directory.is_dir() and not directory.is_symlink()
         and {path.name for path in directory.iterdir()} == set(names),
         "staged assets do not match exact release set")
    paths = [directory / name for name in names]
    need(all(regular(path) for path in paths), "release asset is empty, oversized or nonregular")
    need(paths[-1].read_bytes() == manifest(paths[:-1]).encode("ascii"),
         "release checksum manifest does not match all six peer assets")
    return paths



def draft_record(version: str, directory: Path, record: dict, *, prerelease: bool) -> None:
    expected = {path.name: path for path in checked_assets(version, directory)}
    assets = record.get("assets")
    need(record.get("tag_name") == f"v{version}" and record.get("draft") is True
         and record.get("prerelease") is prerelease
         and isinstance(assets, list) and len(assets) == len(expected),
         "GitHub did not report the complete unpublished draft")
    for item in assets:
        asset = mapping(item, "invalid GitHub release asset")
        name = asset.get("name")
        need(isinstance(name, str) and name in expected, "unexpected or repeated draft asset")
        path = expected.pop(name)
        need(asset.get("state") == "uploaded" and integer(asset.get("size"), path.stat().st_size)
             and asset.get("digest") == f"sha256:{digest(path)}",
             "GitHub draft asset did not retain verified bytes")
    need(not expected, "GitHub draft is missing verified assets")



def publication_snapshot(record: dict, release_id: int, version: str, *,
                         published: bool, prerelease: bool) -> list[tuple[str, int, int, str]]:
    """Stable IDs and uploaded-byte digests, never a URL from server metadata."""
    expected = set(asset_names(version))
    assets = record.get("assets")
    owner = mapping(record.get("author"), "release creator missing")
    need(
        integer(record.get("id"), release_id) and record.get("tag_name") == f"v{version}"
        and record.get("draft") is (not published) and record.get("prerelease") is prerelease
        and (not published or record.get("immutable") is True)
        and owner.get("login") == "github-actions[bot]"
        and isinstance(assets, list) and len(assets) == len(expected),
        "the exact Actions-created draft (or immutable published release) is required",
    )
    rows = []
    for item in assets:
        asset = mapping(item, "invalid release asset")
        name, asset_id, size, digest = (asset.get(key) for key in ("name", "id", "size", "digest"))
        need(isinstance(name, str) and name in expected and integer(asset_id)
             and integer(size) and size <= ARCHIVE_LIMIT
             and matches(f"sha256:{SHA256}", digest) and asset.get("state") == "uploaded",
             "release asset identity or storage is invalid")
        expected.remove(name)
        rows.append((name, asset_id, size, digest))
    need(not expected and len({row[1] for row in rows}) == len(rows),
         "release assets are missing or duplicate")
    return sorted(rows)


def protected_publish(environment: dict, policies: dict, tag: str) -> int:
    rules = environment.get("protection_rules")
    branch = mapping(environment.get("deployment_branch_policy"), "deployment policy missing")
    entries = policies.get("branch_policies")
    need(
        environment.get("name") == PUBLISH_ENV and integer(environment.get("id"))
        and isinstance(rules, list)
        and branch.get("protected_branches") is False and branch.get("custom_branch_policies") is True
        and integer(policies.get("total_count"), 1) and isinstance(entries, list) and len(entries) == 1,
        "publication environment is absent or not restricted to one exact tag",
    )
    policy = mapping(entries[0], "invalid deployment ref rule")
    need(policy.get("name") == tag and policy.get("type") == "tag",
         "publication environment must match just the exact release tag")
    reviewers = [rule for rule in rules
                 if mapping(rule, "invalid environment rule").get("type") == "required_reviewers"]
    need(len(reviewers) == 1, "publication requires GitHub's environment review")
    members = reviewers[0].get("reviewers")
    need(isinstance(members, list) and len(members) == 1 and reviewers[0].get("prevent_self_review") is False,
         "publication must require the sole owner as reviewer")
    member = mapping(members[0], "invalid required reviewer")
    reviewer = mapping(member.get("reviewer"), "invalid reviewer identity")
    need(member.get("type") == "User" and reviewer.get("login") == "mingulov"
         and integer(reviewer.get("id"), OWNER_ID), "unrecognized publication reviewer")
    return environment["id"]


def owner_approval(history, environment_id: int) -> None:
    need(isinstance(history, list), "missing GitHub deployment review history")
    selected = []
    for item in history:
        event = mapping(item, "bad deployment review record")
        envs = event.get("environments")
        need(isinstance(envs, list), "bad review environment list")
        for value in envs:
            env = mapping(value, "bad reviewed environment")
            if integer(env.get("id"), environment_id) and env.get("name") == PUBLISH_ENV:
                selected.append(event)
    need(len(selected) == 1, "expected one review of this exact environment in this run")
    reviewer = mapping(selected[0].get("user"), "environment review user missing")
    need(selected[0].get("state") == "approved" and reviewer.get("login") == "mingulov"
         and integer(reviewer.get("id"), OWNER_ID), "publication did not receive explicit owner approval")


def release_run(run: dict, expected_id: int, attempt: int, commit: str, tag: str) -> None:
    repo = mapping(run.get("repository"), "release run repository missing")
    source = mapping(run.get("head_repository"), "release run source missing")
    need(
        integer(run.get("id"), expected_id) and integer(run.get("run_attempt"), attempt)
        and run.get("path") == RELEASE_WORKFLOW and run.get("event") == "push"
        and run.get("status") == "completed" and run.get("conclusion") == "success"
        and run.get("head_sha") == commit and run.get("head_branch") == tag
        and repo.get("full_name") == source.get("full_name") == REPO
        and integer(repo.get("id")) and integer(source.get("id"), repo["id"]),
        "the selected draft-build workflow did not succeed on the exact stable tag",
    )
    for key in ("actor", "triggering_actor"):
        need(integer(mapping(run.get(key), "release run actor missing").get("id"), OWNER_ID),
             "draft build was not owner-triggered")


def check_board(board: dict, commit: str) -> None:
    lanes, cells, scope = (board.get(key) for key in ("lanes", "results", "scope"))
    merged = board.get("merged_from")
    need(
        board.get("tool") == "run_vm_tests" and board.get("commit") == commit
        and isinstance(board.get("runner"), dict) and bool(board["runner"])
        and isinstance(board.get("python"), dict) and bool(board["python"])
        and isinstance(board.get("consumer_path"), list) and bool(board["consumer_path"])
        and isinstance(merged, list) and len(merged) == len(LANES)
        and all(isinstance(item, str) and item for item in merged)
        and len(set(merged)) == len(merged)
        and scope == sorted(SUITES)
        and isinstance(lanes, list) and len(lanes) == len(LANES)
        and isinstance(cells, list) and len(cells) == len(LANES) * len(SUITES),
        "qualification board is not the exact scoped merged board",
    )
    remaining_lanes = dict(LANES)
    for item in lanes:
        lane = mapping(item, "invalid lane")
        name = lane.get("id")
        need(isinstance(name, str) and name in remaining_lanes,
             "unexpected or repeated qualification lane")
        need(lane.get("accelerator") == "kvm"
             and lane.get("release") == name.removesuffix("-kvm")
             and lane.get("kernel_release") == remaining_lanes.pop(name),
             "qualification lane has wrong kernel/accelerator")
    remaining_cells = {(lane, suite) for lane in LANES for suite in SUITES}
    for item in cells:
        cell = mapping(item, "invalid board cell")
        lane, suite = cell.get("lane"), cell.get("suite")
        need(isinstance(lane, str) and isinstance(suite, str)
             and (lane, suite) in remaining_cells, "unexpected or repeated qualification cell")
        remaining_cells.remove((lane, suite))
        need(
            cell.get("commit") == commit and cell.get("release") == lane.removesuffix("-kvm")
            and cell.get("outcome") == "pass" and cell.get("verdict") == "PASS"
            and integer(cell.get("exit_code"), 0) and integer(cell.get("passes"))
            and integer(cell.get("failures"), 0) and integer(cell.get("envfailures"), 0)
            and cell.get("timed_out") is False and cell.get("kill_residue") == []
            and isinstance(cell.get("run_id"), str) and bool(cell["run_id"])
            and matches(SHA256, cell.get("plan_hash")),
            "qualification contains a nonpassing, mismatched or unsealed cell",
        )
    need(not remaining_lanes and not remaining_cells, "partial qualification board")


def qualification_files(directory: Path, selection: tuple, commit: str) -> None:
    run, attempt, _, _, profile = selection
    envelope = document(directory / "qualification.json")
    files = mapping(envelope.get("files"), "qualification payload hashes missing")
    need(
        envelope.get("schema") == "mojobpf-release-qualification/v1"
        and envelope.get("commit") == commit and envelope.get("profile_sha256") == profile
        and envelope.get("protected_ref") is True
        and integer(envelope.get("run_id"), run) and integer(envelope.get("run_attempt"), attempt)
        and files.keys() == QUALIFICATION_FILES - {"qualification.json"},
        "attested qualification does not match the selected commit/profile/run",
    )
    for name, sha in files.items():
        path = directory / name
        need(regular(path) and matches(SHA256, sha) and digest(path) == sha,
             "qualification payload digest mismatch")
    check_board(document(directory / "matrix-report.json"), commit)
    host = document(directory / "host.json")
    quickstart = document(directory / "guest-quickstart.json")
    for receipt, schema in (
        (host, "mojobpf-host-qualification/v1"),
        (quickstart, "mojobpf-guest-quickstart/v1"),
    ):
        need(receipt.get("schema") == schema and receipt.get("commit") == commit
             and receipt.get("profile_sha256") == profile
             and receipt.get("runner_environment") == "github-hosted",
             "canonical host or guest quickstart receipt identity mismatch")
    host_lanes = mapping(host.get("lanes"), "missing canonical host qualification")
    need(host_lanes.keys() == set(HOST_LANES), "canonical host lanes incomplete")
    for name, value in host_lanes.items():
        lane = mapping(value, "bad host record")
        need(lane.get("task") == f"test-{name}" and integer(lane.get("exit_code"), 0)
             and integer(lane.get("passed")) and integer(lane.get("failed"), 0)
             and integer(lane.get("skipped"), 0), "canonical host lane is not green")
    checks = mapping(quickstart.get("checks"), "missing separate guest quickstart receipts")
    need(checks.keys() == {"tcg", "kvm"}, "guest quickstart requires separate KVM and TCG")
    for mode, value in checks.items():
        lane = mapping(value, "bad guest quickstart record")
        need(lane.get("observed_accelerator") == mode and integer(lane.get("exit_code"), 0)
             and lane.get("kernel_verified") is True
             and lane.get("kernel_release") == QUICKSTART_KERNEL_RELEASE
             and lane.get("load_verified") is True
             and lane.get("unload_verified") is True
             and lane.get("cleanup_verified") is True,
             "guest quickstart lacks observed accelerator, kernel identity, load, unload or cleanup proof")
        if mode == "tcg":
            need("packets_observed" not in lane and "packet_runs" not in lane,
                 "tcg quickstart must not claim packet execution")
            continue
        need(integer(lane.get("packets_observed")), "kvm quickstart lacks packet proof")
        runs = lane.get("packet_runs")
        need(isinstance(runs, list) and len(runs) == len(QUICKSTART_PACKET_RUNS),
             "kvm quickstart must read the map after three then five runs")
        names = set()
        for run, (repeat, reading) in zip(runs, QUICKSTART_PACKET_RUNS):
            entry = mapping(run, "bad kvm packet reading")
            need(integer(entry.get("repeat"), repeat)
                 and integer(entry.get("value"), reading)
                 and isinstance(entry.get("map"), str) and entry["map"],
                 "kvm quickstart lacks the exact 3 then 8 map readings")
            names.add(entry["map"])
        need(len(names) == 1, "kvm quickstart must read the same map twice")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    tag = commands.add_parser("pointer")
    tag.add_argument("message", type=Path)
    prepare = commands.add_parser("stage")
    prepare.add_argument("version")
    prepare.add_argument("dist", type=Path)
    prepare.add_argument("docs", type=Path)
    prepare.add_argument("destination", type=Path)
    verify = commands.add_parser("assets")
    verify.add_argument("version")
    verify.add_argument("directory", type=Path)
    check_draft = commands.add_parser("draft-record")
    check_draft.add_argument("version")
    check_draft.add_argument("directory", type=Path)
    check_draft.add_argument("record", type=Path)
    check_draft.add_argument("scope", choices=("beta", "qualified"))
    for command in ("publish-policy", "publish-approval", "publish-draft-run", "publish-snapshot"):
        pub = commands.add_parser(command)
        pub.add_argument("record", type=Path)
        if command == "publish-policy":
            pub.add_argument("policies", type=Path)
            pub.add_argument("tag")
        elif command == "publish-approval":
            pub.add_argument("environment_id", type=int)
        elif command == "publish-draft-run":
            pub.add_argument("run", type=int)
            pub.add_argument("attempt", type=int)
            pub.add_argument("commit")
            pub.add_argument("tag")
        else:
            pub.add_argument("id", type=int)
            pub.add_argument("version")
            pub.add_argument("scope", choices=("beta", "qualified"))
            pub.add_argument("--published", action="store_true")
    beta = commands.add_parser("beta-scope")
    beta.add_argument("message", type=Path)
    beta.add_argument("commit")
    beta.add_argument("runs", type=Path)
    beta.add_argument("version")
    beta.add_argument("notes", type=Path)
    for command in ("qualification-envelope", "qualification-files", "release-transfer"):
        sub = commands.add_parser(command)
        sub.add_argument("commit")
        if command.startswith("qualification"):
            sub.add_argument("message", type=Path)
        else:
            sub.add_argument("version")
            sub.add_argument("artifact_id", type=int)
            sub.add_argument("run_id", type=int)
            sub.add_argument("attempt", type=int)
            sub.add_argument("sha")
        if command == "qualification-envelope":
            sub.add_argument("run", type=Path)
        if command != "qualification-files":
            sub.add_argument("artifact", type=Path)
            sub.add_argument("archive", type=Path)
        sub.add_argument("directory", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "pointer":
            print(*pointer(args.message.read_text(encoding="utf-8")))
        elif args.command == "stage":
            stage(args.version, args.dist, args.docs, args.destination)
        elif args.command == "assets":
            for entry in checked_assets(args.version, args.directory):
                print(entry)
        elif args.command == "draft-record":
            draft_record(args.version, args.directory, document(args.record), prerelease=args.scope == "beta")
        elif args.command == "publish-policy":
            print(protected_publish(document(args.record), document(args.policies), args.tag))
        elif args.command == "publish-approval":
            owner_approval(parsed_json(args.record), args.environment_id)
        elif args.command == "publish-draft-run":
            release_run(document(args.record), args.run, args.attempt, args.commit, args.tag)
        elif args.command == "publish-snapshot":
            for row in publication_snapshot(document(args.record), args.id, args.version,
                                            published=args.published, prerelease=args.scope == "beta"):
                print(*row)
        elif args.command == "beta-scope":
            selected = beta_pointer(args.message.read_text(encoding="utf-8"))
            need(selected == args.commit,
                 "signed beta commit does not match the tag commit")
            beta_scope(document(args.runs), args.commit)
            beta_notes(args.notes.read_text(encoding="utf-8"), args.version)
        elif args.command.startswith("qualification"):
            selection = pointer(args.message.read_text(encoding="utf-8"))
            if args.command == "qualification-files":
                qualification_files(args.directory, selection, args.commit)
            else:
                repo_id = qualification_run(document(args.run), selection, args.commit)
                run, attempt, artifact, sha, _ = selection
                size = artifact_size(document(args.artifact), artifact, sha, run, args.commit,
                                     f"release-qualification-{run}-{attempt}", repo_id)
                extract_zip(args.archive, args.directory, QUALIFICATION_FILES, sha, size)
        else:
            size = artifact_size(document(args.artifact), args.artifact_id, args.sha,
                                 args.run_id, args.commit,
                                 f"release-assets-{args.run_id}-{args.attempt}", None)
            extract_zip(args.archive, args.directory, set(asset_names(args.version)), args.sha, size)
            checked_assets(args.version, args.directory)
    except (OSError, ValueError, BadZipFile, RecursionError, RuntimeError) as error:
        # External JSON and archive names are not trusted workflow commands.
        print(f"release refused: {ascii(str(error))}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
