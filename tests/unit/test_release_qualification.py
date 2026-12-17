# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Contract pins for .github/workflows/release-qualification.yml.

Every test asserts plain text about the dispatch-only
qualification workflow: who may run it, which lanes run where,
which producer subcommands assemble the set, and that the
status gate leaves no leg optional. Dropped pins are recorded
inline with a rationale, never silently.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release-qualification.yml"

CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
DOWNLOAD = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
ATTEST = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"


def _text():
    assert WORKFLOW.is_file(), "release-qualification workflow is missing"
    return WORKFLOW.read_text(encoding="utf-8")


def _job(text, name):
    body = text.split("\n  %s:\n" % name, 1)[1]
    return re.split(r"\n  [a-z-]+:\n", body, maxsplit=1)[0]


def test_dispatch_only_and_owner_gated():
    text = _text()
    assert text.split("name:", 1)[1].split("\n", 1)[0].strip() == "release-qualification"
    triggers = text.split("on:\n", 1)[1].split("\npermissions:", 1)[0]
    assert re.findall(r"^  ([a-z_]+):", triggers, re.M) == ["workflow_dispatch"]
    assert 'description: "Exact reviewed commit to qualify (full 40-hex SHA)"' in triggers
    assert "required: true" in triggers
    assert '\'["self-hosted", "linux", "x64", "mojobpf-vm"]\'' in triggers
    admit = _job(text, "admit")
    for gate in ("github.repository == 'mingulov/mojobpf'",
                 "github.actor == 'mingulov'",
                 "github.ref == 'refs/heads/release/qualification'",
                 "vars.MOJOBPF_QUALIFICATION_OPT_IN == 'true'"):
        assert gate in admit, gate
    # No hosted-lock existence check: the first dispatch
    # yields the candidate for owner review, and
    # lock-compare fails closed until it is committed.
    assert "test -f ci/kernels.hosted.lock.json" not in admit
    assert "test -f ci/guest_packet_runs.sh" in admit


def test_permissions_are_minimal():
    text = _text()
    assert "\npermissions: {}\n" in text
    assert "contents: write" not in text
    assert "pull-requests:" not in text
    for job in ("admit", "host-unit", "host-package", "toolchain", "guest-evidence"):
        block = _job(text, job)
        assert "contents: read" in block, job
        assert "actions: read" not in block, job
        assert "id-token" not in block, job
        assert "attestations:" not in block, job
    for job in ("merge", "verify"):
        block = _job(text, job)
        assert "contents: read" in block and "actions: read" in block, job
        assert "id-token" not in block, job
        assert "attestations:" not in block, job
    # Attestation holds the OIDC grants alone in its own job,
    # separate from every testing and assembly job, with no
    # checkout and no write access beyond attestations.
    attest = _job(text, "attest")
    assert "id-token: write" in attest
    assert "attestations: write" in attest
    assert "actions: read" in attest
    assert "contents:" not in attest
    assert "permissions:" not in _job(text, "status")


def test_actions_are_pinned():
    text = _text()
    assert re.search(r"[a-z0-9-]+/[a-z0-9-]+@v\d", text) is None, "floating major action reference"
    uses = re.findall(r"uses:\s*(\S+)", text)
    assert len(uses) == 18, uses
    for reference in uses:
        _action, _, revision = reference.partition("@")
        assert len(revision) == 40, reference
        int(revision, 16)
    assert uses.count(CHECKOUT) == 7, uses
    assert uses.count(UPLOAD) == 6, uses
    assert uses.count(DOWNLOAD) == 4, uses
    assert uses.count(ATTEST) == 1, uses
    assert text.count("persist-credentials: false") == 7


def test_host_lanes_are_canonical():
    text = _text()
    # All three host jobs provision the identical canonical
    # .venv so every lane run passes --canonical drift checks.
    assert text.count("mkdir .venv") == 3
    assert text.count("setuptools==84.2.1") == 3
    unit = _job(text, "host-unit")
    assert ".venv/python/bin/python3 ci/test_lanes.py --lane unit --guard-tools --canonical" in unit
    package = _job(text, "host-package")
    assert "PIP_NO_INDEX: '1'" in package
    assert ".venv/python/bin/python3 ci/test_lanes.py --lane package --canonical" in package
    toolchain = _job(text, "toolchain")
    assert "ci/test_lanes.py --lane compiler --canonical" in toolchain
    assert "ci/test_lanes.py --lane smoke --canonical" in toolchain
    assert "bash ci/hosted_compiler.sh provision" in toolchain
    assert "bash ci/hosted_compiler.sh install" in toolchain
    # The receipt needs the canonical compiler lane: the
    # continuous hosted variant reports lane compiler-hosted,
    # which host-json refuses.
    assert "--hosted-compiler" not in text
    for prohibited in ("continue-on-error", "sudo bwrap", "MOJOBPF_TEST_EVIDENCE",
                       "MOJOBPF_TARGET_LEASE", "MOJOBPF_CI_PRODUCER"):
        assert prohibited not in text, prohibited


def test_guest_legs_share_one_provision():
    text = _text()
    guest = _job(text, "guest-evidence")
    assert "runs-on: ${{ fromJSON(inputs.guest_runs_on) }}" in guest
    assert "bash ci/hosted_provision.sh all" in guest
    assert "profile_sha256=" in guest
    assert "ci/qualification_producer.py lock-candidate" in guest
    assert "ci/qualification_producer.py lock-compare" in guest
    assert "--committed ci/kernels.hosted.lock.json" in guest
    assert "name: hosted-lock-candidate" in guest
    assert guest.count("ci/qualification_producer.py run-verify") == 2
    assert "--accelerator tcg" in guest and "--accelerator kvm" in guest
    assert guest.count("--release 6.12.0-061200-generic") == 2
    assert "sh quickstart/counter --manifest examples/xdp_counter/mojobpf.toml" in guest
    assert "test -f object-out/xdp_counter.bpf.o" in guest
    assert "ci/qualification_producer.py run-packets" in guest
    for pin in ("--lane v6.12-kvm", "--pin /sys/fs/bpf/qs-counter",
                "--map mojobpf_map0", "--repeats 3,5", "guest_packet_runs.sh"):
        assert pin in guest, pin


def test_merge_binds_commit_board_and_profile():
    text = _text()
    merge = _job(text, "merge")
    assert "needs: [admit, host-unit, host-package, toolchain, guest-evidence]" in merge
    assert "--workflow vm-matrix.yml" in merge
    assert '"success"' in merge and "headSha" in merge
    assert '--name "vm-matrix-shard-$lane"' in merge
    for lane in ("v6.12-kvm", "v6.6-kvm", "v7.0.14-kvm", "v7.2-kvm", "v7.4-rc4-kvm"):
        assert lane in merge, lane
    assert "vm-matrix-report" not in merge
    assert "ci/run_vm_tests.py --merge" in merge
    assert '"${reports[@]}"' in merge
    assert "--expect-lanes" in merge and "--expect-suites" in merge
    assert "assert len(LANES)==5" in merge
    assert "assert len(SUITES)==28" in merge
    assert "test -s merge-out/matrix-report.json" in merge
    assert "cp merge-out/matrix-report.json qual-set/matrix-report.json" in merge
    # The artifact holds exactly the envelope plus its three
    # payloads; checksums stay in the log only.
    assert "SHA256SUMS" not in text
    assert "ci/qualification_producer.py host-json" in merge
    assert "ci/qualification_producer.py quickstart-json" in merge
    assert "ci/qualification_producer.py envelope" in merge
    assert '--ref "$GITHUB_REF"' in merge
    assert "--required-ref refs/heads/release/qualification" in merge
    assert '"$GITHUB_RUN_ID"' in merge and '"$GITHUB_RUN_ATTEMPT"' in merge
    for log in ("unit.log", "package.log", "compiler.log", "smoke.log"):
        assert log in merge, log
    assert "name: release-qualification-${{ github.run_id }}-${{ github.run_attempt }}" in merge
    assert "archive: true" in merge
    assert "overwrite: false" in merge
    verify = _job(text, "verify")
    assert "needs: merge" in verify
    assert "ci/qualification_producer.py verify" in verify
    assert 'set_name="release-qualification-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"' in verify
    assert "qualification-set" not in verify
    assert '--artifact-id "$artifact"' in verify
    assert "find qual-set -name qualification.json" in verify
    assert "find qual-guest -name profile.sha" in verify
    assert '--dir "$QUAL_SET_DIR"' in verify


def test_attest_signs_the_validated_envelope():
    text = _text()
    attest = _job(text, "attest")
    assert "needs: verify" in attest
    assert ATTEST in attest
    assert "subject-path: subject/qualification.json" in attest
    assert "create-storage-record: false" in attest
    assert "actions/checkout" not in attest


def test_status_gates_every_job():
    text = _text()
    status = _job(text, "status")
    assert "needs: [admit, host-unit, host-package, toolchain, guest-evidence, merge, verify, attest]" in status
    assert "if: always()" in status
    for job in ("admit", "host-unit", "host-package", "toolchain",
                "guest-evidence", "merge", "verify", "attest"):
        assert ("${{ needs.%s.result }}" % job) in status, job
    assert status.count('!= "success"') == 1
    assert "exit 1" in status


def test_concurrency_is_serial():
    text = _text()
    assert "group: release-qualification" in text
    assert "cancel-in-progress: false" in text
