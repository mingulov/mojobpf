# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""CI workflow and lane runner contract controls.

This file pins the workflow shape, which test modules belong to
which lane, and how the runner executes and reports them. The
tool executions the guard admits or refuses are pinned in
test_guard_spawns.py and test_guard_screens.py. Dropped R11 pins
are recorded inline with a rationale, never silently.
"""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests' / 'harness'))

from guard_lane import SELECTOR, lanes  # noqa: E402,F401

WORKFLOW = ROOT / '.github' / 'workflows' / 'vm-matrix.yml'


def _workflow_text():
    assert WORKFLOW.is_file(), 'CI workflow is missing'
    return WORKFLOW.read_text(encoding='utf-8')


WORKFLOWS = sorted(WORKFLOW.parent.glob('*.yml'))
PINNED_ACTION = r'[\w.-]+/[\w./-]+@[0-9a-f]{40}\s+# v\d+(\.\d+)*'


def test_every_action_is_pinned_to_a_commit():
    # The form is the contract, not one version: a Dependabot update
    # changes the commit and its version comment together and passes.
    import re

    assert len(WORKFLOWS) > 1
    for workflow in WORKFLOWS:
        text = workflow.read_text(encoding='utf-8')
        for line in re.findall(r'^\s*(?:-\s+)?uses:\s*(.+?)\s*$', text, re.M):
            assert re.fullmatch(PINNED_ACTION, line), (workflow.name, line)


@pytest.mark.parametrize('line', [
    'actions/checkout@v7',
    'actions/checkout@main # v7.0.1',
    'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
    'actions/checkout@3d3c42e # v7.0.1',
])
def test_unpinned_action_forms_are_refused(line):
    import re

    assert re.fullmatch(PINNED_ACTION, line) is None


def test_ci_runs_each_commit_once():
    text = _workflow_text()
    triggers = text.split('on:\n', 1)[1].split('\nenv:', 1)[0]
    assert '\n  push:\n    branches: [main]\n' in triggers
    assert '\n  pull_request:\n' in triggers


def test_ci_interpreter_comes_from_a_digest_pinned_archive():
    assert 'setup-python' not in _workflow_text()


def test_release_actions_are_pinned():
    import re
    from collections import Counter

    text = WORKFLOW.with_name("release.yml").read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s*([^@\s]+)@", text)
    assert Counter(uses) == {
        "actions/checkout": 3, "actions/attest": 1, "actions/upload-artifact": 1,
    }
    trigger = text.split("on:\n", 1)[1].split("\npermissions:", 1)[0]
    assert trigger.strip() == 'push:\n    tags:\n      - "v*.*.*"'
    assert "\npermissions: {}\n" in text
    assert "MOJOBPF_RELEASE_DRAFT_OPT_IN == 'true'" in text
    assert text.count("persist-credentials: false") == 3
    attest, writer = text.split("  build-and-attest:\n", 1)[1].split("  verify-and-draft:\n", 1)
    assert "if-no-files-found: error" in attest and "overwrite: false" in attest
    assert "id-token: write" in attest and "attestations: write" in attest
    assert "contents: write" not in attest
    assert "id-token: write" not in writer and "attestations: write" not in writer
    assert "contents: write" in writer and "needs: [admit, build-and-attest]" in writer
    assert "bash ci/release_attestation.sh draft" in writer


def test_release_publication_is_manual_and_environment_gated():
    import re

    text = WORKFLOW.with_name("release-publish.yml").read_text(encoding="utf-8")
    triggers = text.split("on:\n", 1)[1].split("\npermissions:", 1)[0]
    assert re.findall(r"^  ([a-z_]+):", triggers, re.M) == ["workflow_dispatch"]
    assert "\npermissions: {}\n" in text
    assert "github.ref_type == 'tag'" in text
    assert "MOJOBPF_RELEASE_PUBLISH_OPT_IN == 'true'" in text
    assert "github.run_attempt == 1" in text
    assert "environment: mojobpf-release-production" in text
    preflight, publish = text.split("  publish:\n", 1)
    assert "contents: write" not in preflight
    assert "needs: preflight" in publish and "contents: write" in publish
    assert "id-token: write" not in text and "attestations: write" not in text
    assert re.findall(r"uses:\s*([^@\s]+)@", text) == ["actions/checkout"] * 2


def test_dependabot_actions_only():
    import re

    text = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert 'package-ecosystem: "github-actions"' in text
    assert len(re.findall(r"package-ecosystem:", text)) == 1, "exactly one ecosystem"
    assert "weekly" in text


def test_scorecard_permissions_and_publication():
    text = WORKFLOW.with_name("scorecard.yml").read_text(encoding="utf-8")
    assert "publish_results: false" in text, "no external publication without an owner call"
    perms = text.split("jobs:", 1)[1].split("permissions:", 1)[1].split("steps:", 1)[0]
    assert "security-events: write" in perms, "scorecard.yml: job block must grant SARIF upload (a comment does not count)"
    assert "contents: read" in perms, "scorecard.yml: job permissions replace top-level; checkout needs contents:read here"
    assert "schedule" not in text and "branch_protection_rule" not in text


def test_test_tree_basenames_are_unique():
    # Suites import siblings by bare module name (sys.path holds
    # every suite directory) and pytest collects without
    # packages: two files sharing a basename collide on import
    # and break whole-tree collection with import-file-mismatch.
    seen = {}
    dupes = set()
    for root in (ROOT / 'tests', ROOT / 'compiler' / 'tests'):
        for path in sorted(root.rglob('*.py')):
            if '__pycache__' in path.parts:
                continue
            if path.name in seen:
                dupes.add(path.name)
            else:
                seen[path.name] = path
    assert not dupes, (
        'duplicate test-tree basenames collide on bare import: '
        + ', '.join(sorted(dupes))
    )


def test_workflow_runs_every_lane_through_the_runner():
    # Each lane-owned module executes in exactly one CI job, and
    # every suite runs through the lane runner (module-per-process,
    # skip-refusing, plugin-scrubbed): no raw pytest invocation
    # may run suites in CI.
    text = _workflow_text()
    assert 'ci/test_lanes.py --lane unit' in text
    assert 'ci/test_lanes.py --lane compiler' in text
    assert 'ci/test_lanes.py --lane package' in text
    assert 'python3 -m pytest' not in text
    assert 'python -m pytest' not in text


def test_workflow_uses_the_pytest_venv_after_installing_mojo():
    text = _workflow_text()
    compiler = text.split('\n  compiler:\n', 1)[1].split('\n  package:\n', 1)[0]
    assert '.venv/python/bin/python3 -m pip install --require-hashes' in compiler
    assert 'bash ci/hosted_compiler.sh run .venv/python/bin/python3 ci/test_lanes.py --lane compiler --hosted-compiler' in compiler
    assert '--lane compiler --canonical' not in compiler
    assert 'run: python3 ci/test_lanes.py --lane compiler' not in compiler


def test_compiler_requires_verified_inputs_and_build():
    job = _workflow_text().split('\n  compiler:\n', 1)[1].split('\n  package:\n', 1)[0]
    steps = [
        'sha256sum -c -',
        'tar -xzf "$archive"',
        '.venv/python/bin/python3 -m pip install --require-hashes',
        'bash ci/hosted_compiler.sh provision',
        'bash ci/hosted_compiler.sh install',
        'bash ci/hosted_compiler.sh run cmake -S compiler',
        'bash ci/hosted_compiler.sh run cmake --build build/lower',
        'ci/test_lanes.py --lane compiler --hosted-compiler',
    ]
    positions = [job.index(step) for step in steps]
    assert positions == sorted(positions)
    for prohibited in ('continue-on-error', 'sudo bwrap', 'MOJOBPF_TEST_EVIDENCE',
                       'MOJOBPF_TARGET_LEASE', 'MOJOBPF_CI_PRODUCER', 'upload-artifact'):
        assert prohibited not in job


def test_private_compiler_provisioning():
    import re
    script = (ROOT / 'ci' / 'hosted_compiler.sh').read_text(encoding='utf-8')
    assert 'sudo' not in script and 'rpm -i' not in script
    assert 'test "$(id -u)" != 0' in script
    assert 'rpmkeys --dbpath "$stage/db" --checksig --verbose' in script
    assert 'key ID 6d9f90a6: OK' in script and 'Payload SHA256 digest: OK' in script
    assert '93642aec521a1e5e96dd715f7ae0ec0850ebc9de09a94ce03cae5263f26cc18a' in script
    packages = re.findall(r'^([0-9a-f]{64}) ([^ ]+\.rpm)$', script, re.MULTILINE)
    assert len(packages) == len(set(packages)) == 14
    assert ('cd6c958ff06a3b6c687f7cf28c597891617b7ba40d42cac0e321663be322b360',
            'gcc15-15.3.1-1.fc44.x86_64.rpm') in packages
    glibc = 'glibc-2.43-9.fc44.x86_64.rpm'
    assert ('594ef5114f0713bdba2a819b70e662e67321755889247ffec2bed31ad6ca4d9f',
            glibc) in packages
    assert 'https://kojipkgs.fedoraproject.org/packages/glibc/2.43/9.fc44/data/signed/6d9f90a6/x86_64/' in script
    assert script.index('fetch "$rpm" "$sha"') < script.index('signature "$rpm"') < script.index('bsdtar -xf ')
    assert '064f371e692aaa3400ac581c89da2843c91437f20c2d9155395a5d0037f33551' in script
    assert 'pixi install --frozen' in script
    run = script.split('    run)\n', 1)[1]
    assert '--unshare-net' in run and '--clearenv' in run
    assert '--ro-bind "$stage/ld.so.cache" /etc/ld.so.cache' in run
    for name in ("libc.so.6", "libm.so.6"):
        assert (f'--ro-bind "$stage/runtime/usr/lib64/{name}" '
                f'/usr/lib/x86_64-linux-gnu/{name}') in script
    assert 'root=/work/mojobpf' in script and '--chdir "$root"' in run


def test_hosted_compiler_uses_the_locked_c_fixture_inputs():
    script = (ROOT / 'ci' / 'hosted_compiler.sh').read_text(encoding='utf-8')
    lock = json.loads((ROOT / 'capabilities' / 'upstream.lock.json').read_text())
    uapi, = [s for s in lock['sources'] if s['id'] == 'linux-uapi']
    release, = [r for r in uapi['versions'] if r['version'] == '6.12.118']
    by_name = {f['name']: f['sha256'] for f in release['files']}
    provision, later = script.split('    install)\n', 1)
    install, run = later.split('    run)\n', 1)
    assert 'gregkh/linux/v6.12.118/include/uapi/linux/' in provision
    for name in ('bpf.h', 'btf.h'):
        assert f"{by_name[name]} {name}" in provision
        assert f'--ro-bind "$stage/uapi/{name}" /usr/include/linux/{name}' in run
    assert '"$stage/uapi/$name" | sha256sum --check -' in provision
    assert 'gcc15-*) dest="$stage/c-fixtures"' in provision
    assert '/gcc-15" -B/usr/lib/x86_64-linux-gnu/ -isystem /usr/include/x86_64-linux-gnu' in provision
    assert 'path="$stage/c-fixtures/usr/bin:$path"' in run
    assert 'bash "$0" run .venv/python/bin/python3 -I -B -' in install
    assert 'sealed_fs.install_sealed(' in install
    assert 'raise SystemExit(' in install
    assert 'print(err' not in install


def test_compiler_checks_out_oracles():
    # The portability module reads fixed, published ancestor blobs.
    compiler = _workflow_text().split('\n  compiler:\n', 1)[1].split('\n  package:\n', 1)[0]
    checkout = compiler.split('- uses: actions/checkout@', 1)[1].split('\n      - ', 1)[0]
    assert "persist-credentials: false" in checkout
    assert "fetch-depth: 0" in checkout


def test_workflow_does_not_repeat_failed_units_without_supervision():
    text = _workflow_text()
    unit = text.split('\n  unit:\n', 1)[1].split('\n  compiler:\n', 1)[0]
    assert 'ci/test_lanes.py --lane unit --guard-tools' in unit
    assert 'lanes.run_lane(' not in unit
    assert 'lanes._run_pytest(' not in unit
    assert "state['proc_stdout']" not in unit


def test_workflow_runs_no_guest_suite_outside_the_matrix():
    # The two guest-owned verifier suites run only as matrix
    # suites (with a target lease); naming them in the workflow
    # outside run_vm_tests.py would duplicate matrix coverage
    # on the wrong harness.
    text = _workflow_text()
    assert 'tests/verifier/test_subset_kernel.py' not in text
    assert 'tests/verifier/test_helper_licenses.py' not in text


def test_workflow_shards_cover_every_locked_lane():
    lock = json.loads(
        (ROOT / 'ci' / 'kernels.lock.json').read_text(encoding='utf-8')
    )
    text = _workflow_text()
    assert len(lock['lanes']) == 6, lock['lanes']
    for lane in lock['lanes']:
        assert ('- %s' % lane['id']) in text, lane['id']


def test_workflow_merges_shards_for_the_checked_out_commit():
    merge = _workflow_text().split('name: merge the shard boards', 1)[1]
    merge = merge.split('name: show the merged board', 1)[0]
    assert '--expect-commit "$(git rev-parse HEAD)"' in merge


def test_workflow_status_asserts_every_job():
    text = _workflow_text()
    for job in ('unit', 'compiler', 'package', 'vm-matrix', 'vm-merge'):
        assert ('needs.%s.result' % job) in text, job


@pytest.mark.parametrize("workflow", ["vm-matrix.yml", "scorecard.yml"])
def test_validation_checkouts_do_not_persist_credentials(workflow):
    text = (WORKFLOW.parent / workflow).read_text(encoding="utf-8")
    assert "\npermissions:\n  contents: read\n" in text
    assert "contents: write" not in text
    checkouts = text.split("- uses: actions/checkout@")[1:]
    assert checkouts
    for checkout in checkouts:
        step = checkout.split("\n      - ", 1)[0]
        assert "persist-credentials: false" in step


@pytest.mark.parametrize("lane", ["unit", "compiler", "package"])
def test_host_lanes_require_no_vm(lane):
    job = _workflow_text().split(f'\n  {lane}:\n', 1)[1]
    following = {"unit": "compiler", "compiler": "package", "package": "vm-matrix"}
    job = job.split(f'\n  {following[lane]}:\n', 1)[0]
    image = "ubuntu-24.04" if lane == "unit" else "ubuntu-22.04"
    assert f"runs-on: {image}" in job
    assert "self-hosted" not in job
    assert "MOJOBPF_VM_RUNNER" not in job
    assert "    if:" not in job
    assert 'PYTHON_VERSION: "3.11.17"' in job
    assert 'echo "$PYTHON_SHA256  $archive" | sha256sum -c -' in job
    if lane == "unit":
        assert "bubblewrap=0.9.0-1ubuntu0.3" in job
        assert 'test "$(dpkg-query' in job
    elif lane == "compiler":
        assert "run: &jammy_sandbox |" in job
        assert "libelf1 " in job and "libelf1t64" not in job
    else:
        assert "run: *jammy_sandbox" in job


def test_sandbox_jobs_share_the_verified_jammy_fixture():
    text = _workflow_text()
    assert text.count("run: &jammy_sandbox |") == 1
    assert text.count("run: *jammy_sandbox") == 1
    step = text.split('run: &jammy_sandbox |', 1)[1].split('\n      - ', 1)[0]
    steps = [
        'set -euo pipefail',
        'test "$(id -u)" -ne 0',
        'test "$(dpkg --print-architecture)" = amd64',
        'version=0.6.1-1ubuntu0.3',
        'archive=706763714e5d19fc7ab2572a6418506e3a4a5d5960e99309707b58117e6b40cb',
        'binary=bf6cf3d4456665f5d80c14eb79a76e0ce87b39a0883e614a161658b4ec33492c',
        'sudo apt-get update',
        'apt-cache show "bubblewrap=$version"',
        'grep -Fx "SHA256: $archive"',
        'apt-get download "bubblewrap=$version"',
        '"$archive" "$deb" | sha256sum --check -',
        'sudo apt-get install -y --no-install-recommends "$deb"',
        'test "$(dpkg-query',
        'test "$(command -v bwrap)" = /usr/bin/bwrap',
        '"$binary" /usr/bin/bwrap | sha256sum --check -',
        'test ! -u /usr/bin/bwrap',
    ]
    positions = [step.index(marker) for marker in steps]
    assert positions == sorted(positions)


def test_package_needs_real_sandbox():
    job = _workflow_text().split('\n  package:\n', 1)[1].split('\n  vm-matrix:\n', 1)[0]
    for marker in ('bwrap --ro-bind / /', '--tmpfs "$GITHUB_WORKSPACE"', '--unshare-net',
                   'test -f "$work/proof"', "PIP_NO_INDEX: '1'"):
        assert marker in job, marker
    assert '"$RUNNER_TEMP/venv/bin/python" ci/test_lanes.py --lane package' in job
    assert 'continue-on-error' not in job and 'sudo bwrap' not in job


def test_hosted_commit_selection():
    text = _workflow_text()
    assert '\n  pull_request:\n    types: [opened, reopened, synchronize]\n' in text
    assert 'pull_request_target' not in text
    assert "HOST_REVISION: ${{ github.event_name != 'pull_request' && github.sha || github.event.pull_request.head.sha }}" in text
    assert text.count('test -n "$HOST_REVISION"') == 3
    host = text.split('\n  vm-matrix:\n', 1)[0]
    assert host.count('ref: ${{ env.HOST_REVISION }}') == 3
    assert host.count('test "$(git rev-parse HEAD)" = "$HOST_REVISION"') == 3


def test_guest_admission_is_explicit():
    text = _workflow_text()
    assert 'workflow_dispatch:\n    inputs:\n      guest_commit:' in text
    gate = ("if: github.event_name == 'workflow_dispatch' && github.ref_type == 'branch' "
            "&& inputs.guest_commit == github.sha && vars.MOJOBPF_VM_RUNNER == 'true'")
    for job in ['vm-matrix', 'vm-merge']:
        block = text.split('\n  ' + job + ':\n', 1)[1].split('    steps:', 1)[0]
        assert gate in block
    status = text.split('\n  vm-status:\n', 1)[1]
    assert "GUEST_REQUESTED: ${{ github.event_name == 'workflow_dispatch' && inputs.guest_commit != '' }}" in status
    assert 'if [ "$GUEST_REQUESTED" = "true" ]; then' in status
    assert 'if [ "$GUEST_REQUESTED" != "true" ]; then' in status
    assert 'echo "Selected commit: $HOST_REVISION"' in status
    assert 'echo "Event commit: $GITHUB_SHA"' in status
    assert 'KVM (5 lanes): NOT RUN' in status
    assert 'TCG (v6.12): NOT RUN' in status


def test_host_status_not_optional():
    status = _workflow_text().split('  vm-status:\n', 1)[1]
    loop = status.split('for result in ', 1)[1].split('; do', 1)[0]
    for job in ('unit', 'compiler', 'package'):
        assert ('needs.%s.result' % job) not in loop
        assert ('if [ "${{ needs.%s.result }}" != "success" ]; then' % job) in status
    for job in ('vm-matrix', 'vm-merge'):
        assert ('needs.%s.result' % job) in loop
    assert 'if [ "$fail" = "0" ] && [ "$all_vm_skipped" = "1" ]; then' in status
    # A board without its shard result or vice versa is never a full run.
    assert 'if [ "${{ needs.vm-matrix.result }}" != "${{ needs.vm-merge.result }}" ]; then' in status


def test_workflow_status_reports_not_run_summary():
    # A hosted compiler pass does not imply kernel or release qualification.
    text = _workflow_text()
    assert 'GITHUB_STEP_SUMMARY' in text
    assert 'Guest matrix: NOT RUN' in text
    assert 'compiler/VM: NOT RUN' not in text
    assert 'not release qualification' in text
    assert 'Only the unit lane executed' not in text


def test_workflow_matrix_requires_a_provisioned_target_lease():
    # The matrix never synthesizes a lease: the shard must fail
    # fast when the runner exports none.
    assert 'MOJOBPF_TARGET_LEASE' in _workflow_text()


def test_arch_portability_stays_out_of_the_matrix(lanes):
    # Documented deferral: no arm64 CI lane exists until an
    # arm64 runner is provisioned, so the guest-owned suite
    # stays out of the matrix (and out of every pytest job)
    # instead of failing red by construction.
    suites = lanes.matrix_suites()
    paths = [path for _name, path, _timeout in suites]
    assert 'tests/kernel/test_arch_portability.py' not in paths
    assert 'arm64' in _workflow_text()


def test_matrix_exclusions_are_pinned_and_valid():
    # The matrix's honest gaps: kernel-joint (CI cannot
    # provision the libbpf-mojo checkout plus .so) and
    # kernel-percpu-hash (no profile admits the kind) on all
    # six lanes. Layouts are recorded for every KVM lane, so
    # kernel-core-layouts runs everywhere. Exact contents pinned:
    # widening an exclusion silently shrinks the gate, and an
    # exclusion for a lane or suite that does not exist is a
    # typo that would excuse the wrong cells.
    spec = importlib.util.spec_from_file_location(
        'run_vm_tests_contract', ROOT / 'ci' / 'run_vm_tests.py'
    )
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    assert runner.LANE_SUITE_EXCLUSIONS == {
        'v6.12-kvm': ('kernel-joint', 'kernel-percpu-hash'),
        'v6.6-kvm': ('kernel-joint', 'kernel-percpu-hash'),
        'v7.0.14-kvm': ('kernel-joint', 'kernel-percpu-hash'),
        'v7.2-kvm': ('kernel-joint', 'kernel-percpu-hash'),
        'v7.4-rc4-kvm': ('kernel-joint', 'kernel-percpu-hash'),
        'v6.12-tcg': ('kernel-joint', 'kernel-percpu-hash'),
    }
    lock = json.loads(
        (ROOT / 'ci' / 'kernels.lock.json').read_text(encoding='utf-8')
    )
    lane_ids = {lane['id'] for lane in lock['lanes']}
    suite_ids = {name for name, _path, _timeout in runner.SUITES}
    assert set(runner.LANE_SUITE_EXCLUSIONS) <= lane_ids
    for skipped in runner.LANE_SUITE_EXCLUSIONS.values():
        assert set(skipped) <= suite_ids
    for lane_id in lane_ids:
        assert 'kernel-joint' in runner.LANE_SUITE_EXCLUSIONS[lane_id]
    core_lanes = {
        lane_id
        for lane_id, skipped in runner.LANE_SUITE_EXCLUSIONS.items()
        if 'kernel-core-layouts' in skipped
    }
    assert core_lanes == set()

# Trust inputs snapshotted at import (collection, before any test
# runs): every guarded child installs from these, so a test that
# mutates os.environ cannot contaminate a later child's trust.
def test_unknown_file_and_node_cannot_disappear(lanes):
    owners = {'unit': ('tests/unit/test_known.py',)}
    lanes.validate_ownership(['tests/unit/test_known.py'], ['tests/unit/test_known.py::test_a'], owners)
    with pytest.raises(ValueError, match='unowned'):
        lanes.validate_ownership(['tests/unit/test_known.py', 'tests/unit/test_new.py'], [], owners)
    with pytest.raises(ValueError, match='unowned'):
        lanes.validate_ownership(['tests/unit/test_known.py'], ['tests/packaging/test_new.py::test_a'], owners)


def test_inventory_distinguishes_build_venvs_from_project_tests(lanes, tmp_path, monkeypatch):
    # A fresh venv can include tests from pip itself. They have no
    # lane owner, but a directory merely named build isn't a venv.
    known = 'tests/unit/test_known.py'
    monkeypatch.setattr(lanes, 'ROOT', tmp_path)
    monkeypatch.setattr(lanes, 'OWNERS', {'unit': (known,)})
    monkeypatch.setattr(lanes, 'collect', lambda modules: [])
    monkeypatch.setattr(lanes, 'matrix_suites', lambda: [])
    (tmp_path / known).parent.mkdir(parents=True)
    (tmp_path / known).touch()
    env = tmp_path / 'build' / 'install-env'
    vendored = env / 'lib' / 'site-packages' / 'pip' / 'test_vendor.py'
    vendored.parent.mkdir(parents=True)
    vendored.touch()
    with pytest.raises(ValueError, match='unowned test file'):
        lanes.inventory()
    (env / 'pyvenv.cfg').touch()
    assert lanes.inventory()['files'] == {known: 'unit'}
    unexpected = tmp_path / 'tests' / 'build' / 'test_new.py'
    unexpected.parent.mkdir()
    unexpected.touch()
    with pytest.raises(ValueError, match='unowned test file: tests/build/test_new.py'):
        lanes.inventory()


def test_duplicate_file_and_collected_node_are_rejected(lanes):
    name = 'tests/unit/test_known.py'
    with pytest.raises(ValueError, match='duplicate'):
        lanes.validate_ownership([name], [name + '::test_a'], {'unit': (name,), 'compiler': (name,)})
    with pytest.raises(ValueError, match='duplicate.*node'):
        lanes.validate_ownership([name], [name + '::test_a'] * 2, {'unit': (name,)})


def test_lane_run_scrubs_inherited_optimization(lanes, tmp_path, monkeypatch):
    # A lane verdict must never come from assert-stripped
    # bytecode: even with PYTHONOPTIMIZE inherited, the child
    # pytest runs with asserts active, so a failing assert
    # fails the module (exit 1) instead of passing vacuously.
    module = tmp_path / "test_optimize_probe.py"
    module.write_text("def test_always_fails():\n    assert False, 'probe'\n")
    report = tmp_path / "report.json"
    monkeypatch.setenv("PYTHONOPTIMIZE", "1")
    outcome = lanes.run_tests([str(module)], str(report))
    assert outcome["failed"] == 1, outcome
    assert outcome["exit"] == 1, outcome


def test_collection_has_exact_file_and_node_owners(lanes):
    result = subprocess.run([sys.executable, '-B', str(SELECTOR), '--check'], cwd=ROOT,
                            capture_output=True, text=True, timeout=300)
    assert result.returncode == 0, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert len(report['nodes']) > 1000
    assert report['nodes']['tests/unit/test_ci_workflow_contract.py::test_unknown_file_and_node_cannot_disappear'] == 'unit'
    # Validate workflow changes even if the native toolchain is unavailable.
    for name in ('test_every_action_is_pinned_to_a_commit', 'test_release_actions_are_pinned',
                 'test_ci_runs_each_commit_once', 'test_dependabot_actions_only'):
        assert report['nodes'].get('tests/unit/test_ci_workflow_contract.py::' + name) == 'unit', name
    assert report['files']['compiler/tests/test_target_model.py'] == 'compiler'
    # 40 at the R2 exit (28 cut + 12 R2 qual suites) plus kernel-percpu-hash.
    assert len(report['matrix_suites']) == 41
    assert report['direct']['tests/kernel/test_mojo_xdp.py'] == 'matrix:kernel-xdp'


def private_lane(tmp_path, modules, *args, serial=()):
    for name, text in modules.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    paths = sorted(modules)
    code = ('import importlib.util; from pathlib import Path; '
            f's=importlib.util.spec_from_file_location("private_lane", {str(SELECTOR)!r}); '
            'm=importlib.util.module_from_spec(s); s.loader.exec_module(m); '
            f'm.ROOT=Path({str(tmp_path)!r}); m.OWNERS={{"unit":{paths!r}}}; '
            f'm.SERIAL_MODULES={tuple(serial)!r}; '
            f'raise SystemExit(m.main(["--lane", "unit", "--guard-tools", *{args!r}]))')
    return subprocess.run([sys.executable, '-B', '-c', code], capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize('state', ['failure', 'cancelled', 'skipped', 'missing', 'queued', 'in_progress'])
def test_full_result_requires_all_results_successful(lanes, state):
    assert lanes.required_result({'source': 'success', 'compiler': state, 'guest': 'success'}, ('source', 'compiler', 'guest')) == 2
    assert lanes.required_result({'source': 'success', 'guest': 'success'}, ('source', 'compiler', 'guest')) == 2
    assert lanes.required_result({'source': 'success', 'compiler': 'success', 'guest': 'success'}, ('source', 'compiler', 'guest')) == 0


def test_hosted_profile_is_distinct(lanes, tmp_path, monkeypatch, capsys):
    module = "compiler/tests/test_sample.py"
    source = tmp_path / module
    source.parent.mkdir(parents=True)
    source.write_text(
        "import os\ndef test_profile():\n"
        "    assert os.environ.get('MOJOBPF_CI_PRODUCER') == 'linux-x64-v1'\n"
    )
    monkeypatch.setattr(lanes, "ROOT", tmp_path)
    monkeypatch.setattr(lanes, "OWNERS", {"compiler": (module,)})
    monkeypatch.setattr(lanes, "canonical_drift", lambda: [])
    monkeypatch.delenv("MOJOBPF_CI_PRODUCER", raising=False)
    monkeypatch.delenv("MOJOBPF_TEST_EVIDENCE", raising=False)
    assert lanes.main(["--lane", "compiler", "--hosted-compiler"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["lane"] == "compiler-hosted"
    assert report["release_qualified"] is False
    assert report["selected_nodes"] == report["observed_nodes"] == 1
    assert report["passed"] == 1
    assert "MOJOBPF_CI_PRODUCER" not in os.environ
    # A subsequent canonical run must not inherit the hosted identity.
    assert lanes.main(["--lane", "compiler", "--canonical"]) == 2
    assert json.loads(capsys.readouterr().out)["lane"] == "compiler"


def test_hosted_profile_cannot_issue_release_evidence(lanes, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("incompatible producer options reached a worker")

    monkeypatch.setattr(lanes, "run_lane", unexpected)
    monkeypatch.setattr(lanes, "canonical_drift", lambda: [])
    monkeypatch.delenv("MOJOBPF_CI_PRODUCER", raising=False)
    monkeypatch.delenv("MOJOBPF_TEST_EVIDENCE", raising=False)
    opts = ["--lane", "compiler", "--hosted-compiler"]
    for flag in ("--canonical", "--collect-only", "--check"):
        assert lanes.main([*opts, flag]) == 2
    for lane in ("unit", "smoke", "package", "guest"):
        assert lanes.main(["--lane", lane, "--hosted-compiler"]) == 2
    monkeypatch.setenv("MOJOBPF_TEST_EVIDENCE", "capture")
    assert lanes.main(opts) == 2
    monkeypatch.delenv("MOJOBPF_TEST_EVIDENCE")
    monkeypatch.setattr(lanes, "canonical_drift", lambda: ["wrong Python"])
    assert lanes.main(opts) == 2
    monkeypatch.setattr(lanes, "canonical_drift", lambda: [])
    monkeypatch.setenv("MOJOBPF_CI_PRODUCER", "linux-x64-v1")
    assert lanes.main(["--lane", "compiler", "--canonical"]) == 2
    assert lanes.main(opts) == 2


def test_lane_reports_unsuccessful_modules(lanes, tmp_path):
    result = private_lane(tmp_path, {
        'tests/unit/test_pass.py': 'def test_ok(): pass\n',
        'tests/unit/test_bad.py': 'def test_bad():\n assert False, "fixture output"\n',
        'tests/unit/test_skip.py': 'import pytest\ndef test_skip():\n pytest.skip("fixture output")\n',
        'tests/unit/test_setup.py': 'import pytest\n@pytest.fixture\ndef broken():\n raise RuntimeError("fixture output")\n'
                                    'def test_needs_setup(broken): pass\n',
        'tests/unit/test_teardown.py': 'import pytest\n@pytest.fixture\ndef cleanup():\n yield\n raise RuntimeError("fixture output")\n'
                                       'def test_cleanup(cleanup): pass\n',
    })
    assert result.returncode == 2, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert report['passed'] == 1 and report['modules'] == 5
    failed = report['failed_modules']
    assert set(failed) == {
        'tests/unit/test_bad.py', 'tests/unit/test_skip.py',
        'tests/unit/test_setup.py', 'tests/unit/test_teardown.py',
    }
    assert failed['tests/unit/test_bad.py']['failed'] == 1
    assert failed['tests/unit/test_skip.py']['skipped'] == 1
    assert failed['tests/unit/test_setup.py']['setup_errors'] == 1
    assert failed['tests/unit/test_teardown.py']['teardown_errors'] == 1
    assert failed['tests/unit/test_teardown.py']['passed'] == 1
    assert failed['tests/unit/test_teardown.py']['pytest_exit'] == 1


def test_failing_test_is_named_with_its_assertion_text(lanes, tmp_path):
    module = 'tests/unit/test_named.py'
    result = private_lane(tmp_path, {module: (
        'import pytest\n'
        '@pytest.mark.parametrize("case", ["first", "second"])\n'
        'def test_value(case):\n'
        '    assert case == "first", "wrong value for " + case\n'
        '@pytest.fixture\ndef broken():\n    raise RuntimeError("no fixture")\n'
        'def test_setup(broken): pass\n'
        'def test_skipped():\n    pytest.skip("not here")\n'
    )})
    assert result.returncode == 2, (result.stdout, result.stderr)
    failed = json.loads(result.stdout)['failed_modules'][module]
    assert failed['failed_nodes'] == [
        module + '::test_value[second]', module + '::test_setup',
        module + '::test_skipped',
    ]
    assert 'wrong value for second' in failed['output_tail']
    # The log a person reads carries the same facts unescaped.
    for text in (*failed['failed_nodes'], 'wrong value for second'):
        assert text in result.stderr


def test_failure_output_is_limited_to_its_last_lines(lanes, tmp_path):
    module = 'tests/unit/test_noisy.py'
    result = private_lane(tmp_path, {module: (
        'def test_noisy():\n'
        '    for number in range(500):\n        print("line-%d." % number)\n'
        '    assert False, "after the noise"\n'
    )})
    tail = json.loads(result.stdout)['failed_modules'][module]['output_tail']
    assert len(tail.splitlines()) == 60
    assert 'line-499.' in tail and 'line-0.' not in tail


def test_each_finished_module_reports_progress(lanes, tmp_path):
    import re

    result = private_lane(tmp_path, {
        'tests/unit/test_a.py': 'def test_a(): pass\n',
        'tests/unit/test_b.py': 'def test_b(): assert False\n',
    })
    lines = re.findall(r'^\[(\d)/2\] (\w+) (\S+) \d+\.\ds$', result.stderr, re.M)
    assert sorted(line[0] for line in lines) == ['1', '2'], result.stderr
    assert {line[2]: line[1] for line in lines} == {
        'tests/unit/test_a.py': 'ok', 'tests/unit/test_b.py': 'FAILED',
    }


@pytest.mark.parametrize('when', ['during', 'after-report'])
def test_killed_worker_fails_the_lane_and_is_named(lanes, tmp_path, when):
    kill = 'os.kill(os.getpid(), signal.SIGKILL)'
    body = {
        'during': f'def test_dies():\n    {kill}\n',
        'after-report': f'import atexit\ndef test_ok():\n    atexit.register(lambda: {kill})\n',
    }[when]
    result = private_lane(tmp_path, {
        'tests/unit/test_a.py': 'def test_a(): pass\n',
        'tests/unit/test_dies.py': 'import os, signal\n' + body,
    })
    assert result.returncode == 2, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert report['exit'] == 2 and report['passed'] == 1
    assert list(report['failed_modules']) == ['tests/unit/test_dies.py']
    assert report['failed_modules']['tests/unit/test_dies.py']['pytest_exit'] == -9
    assert 'tests/unit/test_dies.py' in result.stderr


def test_module_that_drops_collected_nodes_is_named(lanes, tmp_path):
    # Collection sees both nodes, the worker only one.
    module = 'tests/unit/test_shrinks.py'
    result = private_lane(tmp_path, {module: (
        'import sys\ndef test_kept(): pass\n'
        'if "--collect-only" in sys.argv:\n    def test_dropped(): pass\n'
    )})
    assert result.returncode == 2, (result.stdout, result.stderr)
    failed = json.loads(result.stdout)['failed_modules']
    assert failed[module]['missing_nodes'] == [module + '::test_dropped']


def test_two_jobs_run_two_modules_at_once(lanes, tmp_path):
    def waits(own, other):
        return (
            'import pathlib, time\ndef test_meets():\n'
            f'    pathlib.Path({str(tmp_path / own)!r}).touch()\n'
            '    end = time.monotonic() + 30\n'
            f'    while not pathlib.Path({str(tmp_path / other)!r}).exists():\n'
            '        assert time.monotonic() < end, "the other module never ran"\n'
            '        time.sleep(0.02)\n'
        )
    result = private_lane(tmp_path, {
        'tests/unit/test_a.py': waits('a', 'b'),
        'tests/unit/test_b.py': waits('b', 'a'),
    }, '--jobs', '2')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert json.loads(result.stdout)['jobs'] == 2


def test_serial_modules_never_overlap_any_module(lanes, tmp_path):
    names = ['serial_a', 'serial_b', 'plain_a', 'plain_b']
    modules = {
        f'tests/unit/test_{name}.py': (
            'import pathlib, time\nstart = time.monotonic()\ndef test_span():\n'
            '    time.sleep(0.5)\n'
            f'    pathlib.Path({str(tmp_path / name)!r}).write_text('
            '"%r %r" % (start, time.monotonic()))\n'
        ) for name in names
    }
    result = private_lane(
        tmp_path, modules, '--jobs', '4',
        serial=('tests/unit/test_serial_a.py', 'tests/unit/test_serial_b.py'),
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    spans = {name: tuple(map(float, (tmp_path / name).read_text().split())) for name in names}

    def overlap(one, two):
        return spans[one][0] < spans[two][1] and spans[two][0] < spans[one][1]

    for serial in ('serial_a', 'serial_b'):
        for other in names:
            assert other == serial or not overlap(serial, other), (serial, other, spans)


def test_forbidden_attempt_in_a_parallel_worker_fails_the_lane(lanes, tmp_path):
    report = tmp_path / 'summary.json'
    result = private_lane(tmp_path, {
        'tests/unit/test_a.py': 'def test_a(): pass\n',
        'tests/unit/test_b.py': (
            'import subprocess\ndef test_hides_the_refusal():\n'
            '    try:\n        subprocess.run(["clang", "--version"])\n'
            '    except OSError:\n        pass\n'
        ),
    }, '--jobs', '2', '--report', str(report))
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'forbidden tool attempt' in result.stderr
    # The report must not claim success for a lane that failed.
    assert json.loads(report.read_text())['exit'] == 1


@pytest.mark.parametrize('signame', ['SIGINT', 'SIGTERM'])
def test_interrupted_lane_leaves_no_worker_behind(lanes, tmp_path, signame):
    import signal
    import time

    module = tmp_path / 'tests/unit/test_slow.py'
    module.parent.mkdir(parents=True)
    pids = tmp_path / 'pids'
    # The grandchild leads its own session, as guest runs do.
    module.write_text(
        'import os, pathlib, subprocess, sys, time\ndef test_slow():\n'
        '    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],\n'
        '                             start_new_session=True)\n'
        f'    part = pathlib.Path({str(pids) + ".part"!r})\n'
        '    part.write_text("%d %d" % (os.getpid(), child.pid))\n'
        f'    part.rename({str(pids)!r})\n'
        '    time.sleep(60)\n'
    )
    code = ('import importlib.util; from pathlib import Path; '
            f's=importlib.util.spec_from_file_location("private_lane", {str(SELECTOR)!r}); '
            'm=importlib.util.module_from_spec(s); s.loader.exec_module(m); '
            f'm.ROOT=Path({str(tmp_path)!r}); m.OWNERS={{"unit":["tests/unit/test_slow.py"]}}; '
            'raise SystemExit(m.main(["--lane", "unit"]))')
    runner = subprocess.Popen([sys.executable, '-B', '-c', code], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
    try:
        end = time.monotonic() + 60
        while not pids.exists():
            assert runner.poll() is None and time.monotonic() < end, runner.communicate()
            time.sleep(0.05)
        runner.send_signal(getattr(signal, signame))
        _out, err = runner.communicate(timeout=30)
    finally:
        runner.kill()
    assert runner.returncode == 130, err

    def alive(pid):
        try:
            return Path('/proc', pid, 'stat').read_text().rpartition(')')[2].split()[0] != 'Z'
        except (FileNotFoundError, ProcessLookupError):
            return False

    end = time.monotonic() + 10
    while any(map(alive, pids.read_text().split())):
        assert time.monotonic() < end, 'a worker process survived the interrupt'
        time.sleep(0.05)


@pytest.mark.parametrize('count', [1, 2, 3, 4, 7])
def test_shards_partition_every_lane(lanes, count):
    for lane in lanes.OWNERS:
        modules = lanes.lane_modules(lane)
        shards = [lanes.shard_modules(modules, index, count) for index in range(1, count + 1)]
        assert sorted(module for shard in shards for module in shard) == sorted(modules), lane
        assert shards == [lanes.shard_modules(modules, index, count) for index in range(1, count + 1)]


def test_shards_are_balanced_by_weight(lanes, monkeypatch):
    monkeypatch.setattr(lanes, 'MODULE_SECONDS', {'heavy': 110, 'large': 60, 'medium': 40})
    modules = ['light', 'medium', 'large', 'heavy']
    assert lanes.shard_modules(modules, 1, 2) == ['heavy']
    assert sorted(lanes.shard_modules(modules, 2, 2)) == ['large', 'light', 'medium']


def test_serial_modules_are_the_owned_wheel_builders(lanes):
    # These run `pip wheel` in the checkout itself, which writes build/.
    builders = {
        str(path.relative_to(ROOT)) for path in (ROOT / 'tests').rglob('test_*.py')
        if '\ndef _clean_wheel_build_dir(' in path.read_text(encoding='utf-8')
    }
    assert builders and set(lanes.SERIAL_MODULES) == builders
    assert builders <= {module for modules in lanes.OWNERS.values() for module in modules}


def test_shard_runs_only_its_modules_and_writes_the_report(lanes, tmp_path):
    modules = {f'tests/unit/test_{name}.py': 'def test_ok(): pass\n' for name in 'abc'}
    report = tmp_path / 'summary.json'
    seen = []
    for index in ('1', '2'):
        result = private_lane(tmp_path, modules, '--shard', index + '/2', '--report', str(report))
        assert result.returncode == 0, (result.stdout, result.stderr)
        summary = json.loads(report.read_text())
        assert summary == json.loads(result.stdout)
        assert summary['shard'] == index + '/2'
        assert summary['modules'] == len(summary['seconds'])
        seen.extend(summary['seconds'])
    assert sorted(seen) == sorted(modules)


def test_shard_without_modules_is_refused(lanes, tmp_path):
    # A run that tests nothing must not report success.
    report = tmp_path / 'summary.json'
    report.write_text('{"exit": 0}')
    result = private_lane(tmp_path, {'tests/unit/test_a.py': 'def test_a(): pass\n'},
                          '--shard', '2/2', '--report', str(report))
    assert result.returncode == 2, (result.stdout, result.stderr)
    assert 'no modules' in result.stderr
    assert not report.exists(), 'a stale report outlived a failed run'


@pytest.mark.parametrize('args', [
    ('--shard', '0/3'), ('--shard', '4/3'), ('--shard', '3'), ('--jobs', '0'),
])
def test_invalid_shard_or_jobs_is_refused(lanes, args):
    with pytest.raises(SystemExit) as refused:
        lanes.main(['--lane', 'unit', *args])
    assert refused.value.code == 2


def test_lane_preserves_success_summary_shape(lanes, tmp_path):
    result = private_lane(tmp_path, {'tests/unit/test_ok.py': 'def test_ok(): pass\n'})
    assert result.returncode == 0, (result.stdout, result.stderr)
    summary = json.loads(result.stdout)
    seconds = summary.pop('seconds')
    assert list(seconds) == ['tests/unit/test_ok.py'] and seconds['tests/unit/test_ok.py'] > 0
    assert summary == {
        'lane': 'unit', 'modules': 1, 'selected_nodes': 1,
        'observed_nodes': 1, 'passed': 1, 'exit': 0,
        'shard': '1/1', 'jobs': min(4, os.cpu_count()),
    }


def test_required_import_skip_cannot_pass_lane(lanes, tmp_path):
    result = private_lane(tmp_path, {
        'tests/unit/test_a.py': 'def test_pass(): pass\n',
        'tests/unit/test_b.py': 'import pytest\npytest.skip("required dependency missing", allow_module_level=True)\n',
    })
    assert result.returncode == 2, (result.stdout, result.stderr)
    assert 'skip' in (result.stdout + result.stderr).lower()


def test_required_import_skip_cannot_pass_collection(lanes, tmp_path):
    path = tmp_path / 'test_required.py'
    path.write_text('import pytest\npytest.skip("required dependency missing", allow_module_level=True)\n')
    passing = tmp_path / 'test_passing.py'
    passing.write_text('def test_pass(): pass\n')
    with pytest.raises(ValueError, match='skip'):
        lanes.collect([str(path), str(passing)])


def test_modules_do_not_share_process_global_state(lanes, tmp_path):
    result = private_lane(tmp_path, {
        'tests/unit/test_a.py': 'def test_changes_process_state():\n import os\n os.environ["CI_OWNED_PROCESS_STATE"]="changed"\n',
        'tests/unit/test_b.py': 'def test_starts_clean():\n import os\n assert "CI_OWNED_PROCESS_STATE" not in os.environ\n',
    })
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert '2' in result.stdout


def test_inherited_collect_only_addopts_cannot_fake_execution(lanes, tmp_path, monkeypatch):
    # PYTEST_ADDOPTS=--collect-only in the lane's own environment
    # must not fake a pass: the runner scrubs it, and the
    # canary proves the test body really executed.
    canary = tmp_path / 'executed-canary'
    monkeypatch.setenv('PYTEST_ADDOPTS', '--collect-only')
    result = private_lane(tmp_path, {
        'tests/unit/test_a.py': f'def test_pass():\n open({str(canary)!r}, "w").write("ran")\n',
    })
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert canary.is_file(), 'collect-only addopts must not suppress execution'


def test_setup_error_cannot_pass_as_execution(lanes, tmp_path):
    # A setup error produces no call report: passed + failed !=
    # nodes, so the module fails evidence instead of passing
    # with zero failures.
    result = private_lane(tmp_path, {
        'tests/unit/test_a.py': 'import pytest\n@pytest.fixture\ndef broken():\n raise RuntimeError("setup boom")\n'
                               'def test_needs_setup(broken):\n pass\n',
    })
    assert result.returncode == 2, (result.stdout, result.stderr)


def test_missing_guard_runtime_refuses_guarded_lane(lanes, tmp_path, monkeypatch):
    # A mandatory unavailable guard stops the lane: no warning
    # plus unguarded execution.
    monkeypatch.setattr(lanes, 'guard_runtime', None)
    with pytest.raises(RuntimeError, match='refusing unguarded lane'):
        lanes.install_guard(str(tmp_path / 'attempts.jsonl'), str(tmp_path))

    def _boom(lane, work):
        raise AssertionError('lane must not run without its guard')

    monkeypatch.setattr(lanes, 'run_lane', _boom)
    outcome = lanes.main(['--lane', 'unit', '--guard-tools'])
    assert outcome == 2


# DROPPED R11 pins (ownership group), each with rationale:
# - native-preflight contract (--check-prerequisites + MOJOBPF_CI_NATIVE_CONTRACT):
#   no counterpart exists at tip; the compiler lane runs pytest with no native gate.
# - workflow executor/gate pins (pull_request_target, permissions, required gates):
#   they pin the R11 branch's workflow jobs, which do not exist at tip; workflow
#   shape is CI-owned, not guard-owned.
