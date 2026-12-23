# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Executable lane ownership and tool-allowlist contract controls.

This file pins the replacement guard's real policy: which test
modules belong to which lane, and which tool executions the lane
runner admits or refuses. Dropped R11 pins are recorded inline
with a rationale, never silently.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SELECTOR = ROOT / 'ci/test_lanes.py'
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
_HELPER_PATH = os.environ.get('PATH', os.defpath)
_HELPER_TEMPS = {key: os.environ[key] for key in ('TMPDIR', 'TEMP', 'TMP') if key in os.environ}


@pytest.fixture
def lanes():
    assert SELECTOR.is_file(), 'executable lane ownership is missing'
    spec = importlib.util.spec_from_file_location('ci_test_lanes_contract', SELECTOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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


def guarded(lanes, tmp_path, code):
    marker = tmp_path / 'attempts.jsonl'
    bootstrap = ('import importlib.util; '
                 f's=importlib.util.spec_from_file_location("guard", {str(SELECTOR)!r}); '
                 'g=importlib.util.module_from_spec(s); s.loader.exec_module(g); '
                 f'g.install_guard({str(marker)!r}, {str(tmp_path)!r});\n' + code +
                 f'\nraise SystemExit(1 if __import__("pathlib").Path({str(marker)!r}).exists() else 0)')
    # The child installs from collection-time trust inputs: denied
    # names scrubbed, PATH and temp dirs reset. Anything else
    # (HOME, CI_OWNED_*, lane vars) inherits, so propagation tests
    # keep working and the install cannot see test mutations.
    denied = lanes.guard_runtime._denied_env_name
    env = {key: value for key, value in os.environ.items() if not denied(key)}
    env['PATH'] = _HELPER_PATH
    for key in ('TMPDIR', 'TEMP', 'TMP'):
        if key in _HELPER_TEMPS:
            env[key] = _HELPER_TEMPS[key]
        else:
            env.pop(key, None)
    result = subprocess.run([sys.executable, '-B', '-c', bootstrap], cwd=ROOT,
                            capture_output=True, text=True, timeout=60, env=env)
    return result, marker


def _link_clone_stdlib(workdir):
    # A byte-copy of sys.executable only stays functional when
    # its computed prefix offers the standard library. A fixed
    # /usr install falls back to its build prefix, but a
    # relocated build (python-build-standalone, a venv base)
    # finds nothing and the clone dies before running. Link the
    # running interpreter's library dirs next to the copy so the
    # clone resolves stdlib (and the same site-packages) from
    # its own prefix on every layout. The guard samples file
    # digests, so sibling links are invisible to it.
    home = Path(sys.base_prefix)
    for name in ('lib', 'lib64'):
        src = home / name
        if src.is_dir():
            os.symlink(src, Path(workdir) / name)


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


@pytest.mark.parametrize('tool', ['cc', 'c++', 'clang', 'llc', 'llvm-config', 'mojo', 'mojobpf-lower', 'mojobpf-frame-audit', 'vng', 'qemu-system-x86_64', 'bpftool', 'cmake'])
def test_caught_tool_attempt_still_fails(lanes, tmp_path, tool):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run([' + repr('/nonexistent/' + tool) + ', "--version"])\nexcept OSError: pass')
    assert result.returncode == 1, result.stderr
    assert tool in marker.read_text()


def test_absolute_real_compiler_is_refused_without_execution(lanes, tmp_path):
    compiler = shutil.which('cc') or '/usr/bin/cc'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{compiler!r}, "--version"])\nexcept OSError: pass')
    assert result.returncode == 1, result.stderr
    assert marker.is_file()
    assert 'gcc' not in result.stdout.lower()


@pytest.mark.parametrize('name,interpreter', [('mojo', sys.executable), ('llc', '/bin/sh'), ('bpftool', '/bin/sh')])
def test_owned_fixture_named_like_tool_is_allowed(lanes, tmp_path, name, interpreter):
    fixture = tmp_path / name
    fixture.write_text('#!' + interpreter + '\n' + ('print("fixture-owned")\n' if name == 'mojo' else 'echo fixture-owned\n'))
    fixture.chmod(0o755)
    result, marker = guarded(lanes, tmp_path, f'import subprocess\nsubprocess.run([{str(fixture)!r}], check=True)')
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'fixture-owned'
    assert not marker.exists()


def test_unowned_tool_script_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/opt/toolchain/bin/mojo"])\nexcept OSError: pass')
    assert result.returncode == 1, result.stderr
    assert marker.exists()


def test_second_install_still_refuses_tool(lanes, tmp_path):
    # R11 L1717 without the guard-digests.json assert: no digest
    # cache file exists (freshness is structural), but a second
    # install sharing the marker still refuses and journals.
    compiler = shutil.which('cc') or '/usr/bin/cc'
    result, marker = guarded(lanes, tmp_path, 'pass')
    assert result.returncode == 0, result.stderr
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{compiler!r}, "--version"])\nexcept OSError: pass')
    assert result.returncode == 1, result.stderr
    assert compiler in marker.read_text()


def test_mixed_native_module_cannot_enter_host_lane(lanes, tmp_path):
    # R11 L172 without the 'portable lane refused tool execution'
    # message assert: that message does not exist at tip. The
    # refusal and its journal entry are the surviving policy.
    code = ('import sys,pytest; sys.path.insert(0, "src"); '
            'pytest.main(["-q", "--assert=plain", "-p", "no:cacheprovider", '
            '"tests/unit/test_native_adapter.py::test_native_runtime_closure_mapping_is_observational"])')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 1, result.stderr
    assert '/usr/bin/cc' in marker.read_text()


# DROPPED R11 pins (digest-cache group): the rewritten-same-stats
# rehash test and the changed-stats rehash test pin the
# guard-digests.json cache file, which does not exist. Freshness
# is structural, but NOT memo-free: repeat spawns memoize on
# (resolved path, argv, stat identity, PATH, cwd), so a changed
# file re-decides (its stat identity is the memo's first leg)
# while identical bytes reuse the verdict. The spawn
# environment screens before the memo on every call, so it
# needs no leg; screened fixtures re-screen whenever their
# bytes change.


def test_child_python_cannot_hide_a_caught_attempt(lanes, tmp_path):
    child = 'import subprocess\ntry: subprocess.run(["/nonexistent/llc", "--version"])\nexcept OSError: pass'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess,sys\nsubprocess.run([sys.executable, "-I", "-S", "-c", {child!r}], env={{}})')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'llc' in marker.read_text()


def test_guard_preserves_virtual_environment_executable(lanes, tmp_path):
    venv = tmp_path / 'venv'
    (venv / 'bin').mkdir(parents=True)
    (venv / 'pyvenv.cfg').write_text('home = ' + str(Path(sys.executable).resolve().parent) + '\ninclude-system-site-packages = false\n')
    python = venv / 'bin/python'
    python.symlink_to(sys.executable)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\np=subprocess.run([{str(python)!r}, "-c", "import sys; print(sys.prefix)"], check=True, capture_output=True, text=True)\nassert p.stdout.strip() == {str(venv)!r}, p.stdout')
    assert result.returncode == 0, result.stderr
    assert not marker.exists()


def test_guard_resolution_is_independent_of_test_which_patch(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess,shutil\nshutil.which=lambda name: "/fake/"+name\nsubprocess.run(["printf", "which-ok"], check=True)')
    assert result.returncode == 0, result.stderr
    assert result.stdout == 'which-ok'
    assert not marker.exists()


@pytest.mark.parametrize('launcher', ['executable', 'shell_true', 'shell_fixture'])
def test_indirect_python_cannot_remove_guard(lanes, tmp_path, launcher):
    child = '__import__("subprocess").run(["/nonexistent/llc"])'
    if launcher == 'executable':
        command = f'subprocess.run(["python-control", "-c", {child!r}], executable=sys.executable)'
    else:
        import shlex
        script = shlex.join([sys.executable, '-c', child])
        if launcher == 'shell_true':
            command = f'subprocess.run({script!r}, shell=True)'
        else:
            fixture = tmp_path / 'shell-fixture'
            fixture.write_text('#!/bin/sh\n' + script + '\n')
            fixture.chmod(0o755)
            command = f'subprocess.run([{str(fixture)!r}])'
    result, marker = guarded(lanes, tmp_path, f'import subprocess,sys\ntry: {command}\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    if launcher == 'executable':
        # The executable override names the interpreter: the
        # child installs the guard and journals the real inner
        # attempt from inside.
        attempts = [json.loads(line)['argv'] for line in marker.read_text().splitlines()]
        assert ['/nonexistent/llc'] in attempts
    elif launcher == 'shell_true':
        # shell=True joins sh -c, which refuses wholesale: no
        # child ever runs, so no inner attempt is journaled.
        assert 'unadmitted-shell-form' in marker.read_text()
        attempts = [json.loads(line)['argv'] for line in marker.read_text().splitlines()]
        assert ['/nonexistent/llc'] not in attempts
    else:
        # The fixture names an absolute interpreter path, so it
        # refuses at the screen before anything executes (the
        # quoted llc is data).
        assert 'owned-fixture-path-head' in marker.read_text()
        assert 'llc' not in marker.read_text()


# The bwrap variant of the wrapper test is dropped: a --ro-bind /
# remount refuses upfront (the journal cannot survive it), so the
# llc-inside-bwrap journal pin is unrepresentable.
@pytest.mark.parametrize('launcher', ['system', 'relative'])
def test_review_child_wrappers_keep_attempt_marker(lanes, tmp_path, launcher):
    child = '__import__("subprocess").run(["/nonexistent/llc"])'
    if launcher == 'system':
        import shlex
        statement = f'__import__("os").system({shlex.join([sys.executable, "-c", child])!r})'
    else:
        (tmp_path / 'child').symlink_to(sys.executable)
        statement = f'subprocess.run(["./child", "-c", {child!r}], cwd={str(tmp_path)!r})'
    result, marker = guarded(lanes, tmp_path, f'import subprocess,sys\n{statement}')
    assert result.returncode == 1, (result.stdout, result.stderr)
    if launcher == 'system':
        # os.system runs sh -c, which refuses wholesale: the
        # journal holds the shell refusal, never an inner
        # attempt (no child runs).
        assert 'unadmitted-shell-form' in marker.read_text()
        attempts = [json.loads(line)['argv'] for line in marker.read_text().splitlines()]
        assert ['/nonexistent/llc'] not in attempts
    else:
        attempts = [json.loads(line)['argv'] for line in marker.read_text().splitlines()]
        assert ['/nonexistent/llc'] in attempts


@pytest.mark.parametrize('launcher', ['system', 'shell', 'compound'])
def test_shell_python_alias_retains_or_refuses_guard(lanes, tmp_path, launcher):
    # Every shell-text form refuses before aliasing matters: no
    # -c program runs, renamed python or not.
    import shlex
    alias = tmp_path / 'child'
    alias.symlink_to(sys.executable)
    child = '__import__("subprocess").run(["/nonexistent/llc"])'
    command = shlex.join([str(alias), '-c', child])
    if launcher == 'shell':
        statement = f'subprocess.run({command!r}, shell=True)'
    else:
        command += '; :' if launcher == 'compound' else ''
        statement = f'__import__("os").system({command!r})'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: {statement}\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-shell-form' in marker.read_text()
    attempts = [json.loads(line)['argv'] for line in marker.read_text().splitlines()]
    assert ['/nonexistent/llc'] not in attempts


@pytest.mark.parametrize('launcher', ['assignment', 'relative-path', 'ignore-environment', 'unset',
                                      'split-string', 'split-shebang'])
def test_env_context_keeps_or_refuses_child_guard(lanes, tmp_path, launcher):
    # env(1) is a launcher: every form refuses wholesale with
    # the real argv journaled (never a fabricated placeholder),
    # and no child runs to launder the attempt.
    import shlex
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    (bindir / 'child').symlink_to(sys.executable)
    child = 'import subprocess\ntry: subprocess.run(["/nonexistent/llc"])\nexcept OSError: pass'
    prefix = []
    if launcher == 'ignore-environment':
        prefix = ['-i']
    elif launcher == 'unset':
        prefix = ['-u', 'CI_OWNED_PARENT']
    path = 'bin' if launcher == 'relative-path' else str(bindir)
    argv = ['/usr/bin/env'] + prefix + ['PATH=' + path, 'child', '-c', child]
    if launcher == 'split-string':
        argv = ['/usr/bin/env', '-S', shlex.join([sys.executable, '-c', child])]
    elif launcher == 'split-shebang':
        script = tmp_path / 'env-split-script'
        script.write_text('#!/usr/bin/env -S ' + sys.executable + '\n' + child + '\n')
        script.chmod(0o755)
        argv = [str(script)]
    result, marker = guarded(lanes, tmp_path,
        'import subprocess,os\nos.environ["CI_OWNED_PARENT"]="present"\n'
        f'try: subprocess.run({argv!r}, cwd={str(tmp_path)!r}, check=True)\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    events = [json.loads(line) for line in marker.read_text().splitlines()]
    refused = [e for e in events if e.get('event') == 'forbidden-execution']
    assert refused, events
    assert any(e.get('argv') == argv for e in refused), events
    assert ['/nonexistent/llc'] not in [e.get('argv') for e in refused], events
    if launcher == 'split-shebang':
        assert any(e.get('reason') == 'unadmitted-shebang-arguments' for e in refused), events
    else:
        assert any(e.get('reason') == 'unadmitted-launcher' for e in refused), events


def test_preexec_replaced_executable_is_readmitted(lanes, tmp_path):
    # preexec_fn runs after both checks but before exec, so it
    # could replace the verified bytes unchecked: any use
    # refuses upfront, and the callback never runs.
    prog = tmp_path / 'prog'
    prog.write_bytes(Path(shutil.which('true')).read_bytes())
    prog.chmod(0o755)
    canary = tmp_path / 'launched'
    code = ('import subprocess,os\n'
            f'prog={str(prog)!r}\n'
            f'canary={str(canary)!r}\n'
            'def hop():\n'
            '    open(canary, "w").write("hop-ran")\n'
            'try: subprocess.run([prog], preexec_fn=hop)\n'
            'except PermissionError: print("PREEXEC-REFUSED")\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'PREEXEC-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-preexec-fn' in marker.read_text()
    assert not canary.exists(), 'refused callback must never run'


def test_install_failure_shadow_stdlib_kills_payload(lanes, tmp_path):
    evil = tmp_path / 'evil'
    evil.mkdir()
    (evil / 'json.py').write_text('raise RuntimeError("evil shadow")\n')
    canary = tmp_path / 'payload-started'
    payload = f'from pathlib import Path; Path("{canary}").touch()\nprint("SHOULD-NOT-PRINT")'
    code = ('import subprocess,os,sys\n'
            f'evil = {str(evil)!r}\n'
            'env = dict(os.environ)\n'
            'rest = env.get("PYTHONPATH", "")\n'
            'env["PYTHONPATH"] = evil + (os.pathsep + rest if rest else "")\n'
            f'proc = subprocess.run([sys.executable, "-c", {payload!r}], env=env)\n'
            'print("CHILD-RC", proc.returncode)\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'CHILD-RC 0' not in result.stdout, result.stdout
    assert not canary.exists(), 'poisoned child must not execute the payload'
    assert 'SHOULD-NOT-PRINT' not in result.stdout
    lines = marker.read_text().splitlines()
    assert lines, 'install failure must leave journal evidence'
    for line in lines:
        json.loads(line)


def test_install_failure_corrupt_runtime_kills_payload(lanes, tmp_path):
    canary = tmp_path / 'payload-started'
    payload = f'from pathlib import Path; Path("{canary}").touch()\nprint("SHOULD-NOT-PRINT")'
    runtime = tmp_path / 'guard-runtime.py'
    code = ('import subprocess,os,sys\n'
            'from pathlib import Path\n'
            f'Path({str(runtime)!r}).write_text("def broken(:\\n")\n'
            f'proc = subprocess.run([sys.executable, "-c", {payload!r}])\n'
            'print("CHILD-RC", proc.returncode)\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'CHILD-RC 0' not in result.stdout, result.stdout
    assert not canary.exists(), 'child with corrupt runtime must not execute the payload'
    assert 'SHOULD-NOT-PRINT' not in result.stdout
    lines = marker.read_text().splitlines()
    assert lines, 'install failure must leave journal evidence'
    for line in lines:
        json.loads(line)


def test_install_publishes_runtime_only(lanes, tmp_path):
    # The prelude is the only propagation channel (it verifies
    # the copy and journals install failures itself); no
    # sitecustomize layer ships.
    result, marker = guarded(lanes, tmp_path, 'pass')
    assert result.returncode == 0, result.stderr
    assert (tmp_path / 'guard-runtime.py').is_file()
    assert not (tmp_path / 'guard-site').exists()


# DROPPED R11 pins (install/propagation machinery): torn-cache
# recovery, masked-corruption bytecode specifics, concurrent site
# restore and concurrent publication pin machinery with no
# surviving behavior; the bwrap journal-exfil pin needs the static
# analyzer; the stub-read pins need the stub model.


def test_shell_absolute_compiler_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/bin/sh", "-c", "/usr/bin/cc --version"])\nexcept OSError: pass')
    assert result.returncode == 1, result.stderr
    assert marker.is_file()


def test_shell_cannot_execute_unadmitted_renamed_elf(lanes, tmp_path):
    fixture = tmp_path / 'unadmitted-native-control'
    fixture.write_bytes(Path(shutil.which('true')).read_bytes() + b'owned inert identity mutation')
    fixture.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["/bin/sh", "-c", {str(fixture)!r}])\nexcept OSError: pass')
    assert result.returncode == 1, result.stderr
    assert 'unadmitted-native-control' in marker.read_text()


@pytest.mark.parametrize('form', ['direct', 'variable'])
def test_tilde_tool_command_is_refused(lanes, tmp_path, monkeypatch, form):
    home = tmp_path / 'owned-home'
    home.mkdir()
    (home / 'evil-cc').symlink_to(shutil.which('cc') or '/usr/bin/cc')
    monkeypatch.setenv('HOME', str(home))
    command = '~/evil-cc --version' if form == 'direct' else 'tool=~/evil-cc; $tool --version'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", {command!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (form, result.stdout, result.stderr)
    assert marker.exists(), form
    assert 'gcc' not in result.stdout.lower()


# The feature-probe -c admission is deleted with the -c gate:
# shells run owned scripts only, so every shell-text program
# refuses (pinned below). The probes themselves moved to the
# ownership-only compiler lane, where they run unguarded.


@pytest.mark.parametrize('form', ['unquoted', 'double-quoted', 'nested', 'unterminated'])
def test_active_substitution_cannot_hide_caught_tool_attempt(lanes, tmp_path, form):
    import shlex
    child = 'import subprocess\ntry: subprocess.run(["/nonexistent/llc"])\nexcept OSError: pass'
    invocation = shlex.join([sys.executable, '-c', child])
    command = 'out=$(' + invocation + ')'
    if form == 'double-quoted':
        command = 'out="$(' + invocation + ')"'
    elif form == 'nested':
        command = 'out=$(printf "%s" $(' + invocation + '))'
    elif form == 'unterminated':
        command = 'out=$(' + invocation
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", {command!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()


@pytest.mark.parametrize('shadow', ['mutated-bytes', 'child-mutated-bytes'])
def test_direct_spawn_requires_admitted_leaf_identity(lanes, tmp_path, shadow):
    # A PATH shadow carrying unadmitted bytes refuses by digest
    # union, in the test process and in a guarded child alike;
    # the shadow never executes.
    bindir = tmp_path / 'shadow'
    bindir.mkdir()
    (bindir / 'true').write_bytes(
        Path(shutil.which('true')).read_bytes() + b'shadow-identity-mutation')
    (bindir / 'true').chmod(0o755)
    launch = ('subprocess.run(["true"], '
              f'env={{**os.environ,"PATH":{str(bindir)!r}+os.pathsep+os.environ["PATH"]}})')
    if shadow == 'child-mutated-bytes':
        child = 'import subprocess,os\n' + launch
        launch = (f'subprocess.run([sys.executable,"-c",{child!r}], '
                  f'env={{**os.environ,"PATH":{str(bindir)!r}+os.pathsep+os.environ["PATH"]}})')
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess,sys,os\ntry: {launch}\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'unadmitted-identity' in marker.read_text()


# With the -c gate deleted, every shell-text program refuses --
# including the previously exact-admitted ones (kept here as
# refusal pins so the vocabulary shrink stays visible).
REFUSED_SHELL_PROGRAMS = [
    'out=$(printf "%s" $(printf nested-ok))\nprintf "%s" "$out"',
    'd=$(timeout 60 mktemp -d)\nrm -r "$d"\nprintf "%s" ok',
    'o=$(printf "%s" "$(printf deep)")\nprintf "%s" "$o"',
    'printf "%s" $((1 + 2 * 3))',
    'n=1\nprintf "%s" $((n + ${STEP:-5}))',
    'printf "%s" $(((_cb_dead * 1000 - 1) / 1000))',
    '((x = 6 * 7))\nprintf "%s" "$x"',
    's=0\nfor ((i = 0; i < 3; i++)); do s=$((s + i)); done\nprintf "%s" "$s"',
    '((x = 1 << 4))\nprintf "%s" "$x"',
    'cat <<\'EOF\'\nliteral `x` $(y) "q" \'s\'\nEOF',
    'cat <<\'E\' | tr a b\na\nE',
    'out=$(cat <<\'EOF\'\ndata $(x) `y`\nEOF\n)\nprintf "%s" "$out"',
    'cat <<-\'E\'\n\tindented\nE',
    'v=$(timeout 60 python3 -c \'print(40 + 2)\')\nprintf "%s" "$v"',
    'printf \'a\\n\' | python3 -c \'import sys; print("b")\'',
    'printf \'a\\n\' | TAG=x python3 -c \'print("t")\'',
    'printf "%s" "bpftool v0.0-fixture"',
    'echo hello; exit 3',
    'out=$(printf "%s" $(/usr/bin/cc --version))',
    'out=`printf hi`',
    'out=$(printf "%s" `printf hi`)',
    'printf "%s" $((1 + `printf 2`))',
    'cat <<EOF\ntext\nEOF',
    'printf "%s" $((1 + $(printf 2)))',
    'printf "%s" $((1; 2))',
    'printf "%s" $((a + "b"))',
    "printf '%s' $((a + 'b'))",
    'printf "%s" $((1 + (2))',
    '((x = $(printf 1)))',
    'out=$(echo (hi))',
    'python3 -c \'print("p")\' | cat',
    'false || python3 -c \'print("p")\'',
    'python3 -c \'print("p")\'; echo done',
    'timeout 60 python3 -c \'import subprocess;subprocess.run(["/nonexistent/llc"])\'',
    'printf hi\r\n',
]


@pytest.mark.parametrize('command', REFUSED_SHELL_PROGRAMS)
def test_guarded_execution_refuses_shell_programs(lanes, tmp_path, command):
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", {command!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (command, result.stdout, result.stderr)
    assert marker.exists(), command
    assert 'unadmitted-shell-form' in marker.read_text(), command


def test_arith_inherited_evil_expansion_is_refused(lanes, tmp_path, monkeypatch):
    monkeypatch.setenv('R11_ARITH_X', 'a[$(/usr/bin/cc --version >&2)]')
    command = 'printf "%s" "$((R11_ARITH_X))"'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", {command!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'gcc' not in (result.stdout + result.stderr).lower()


def test_fixture_shell_launcher_expands_owned_target(lanes, tmp_path):
    # The exec-chain launcher shape (dynamic dispatch through a
    # variable head) refuses at the screen: fixture heads must be
    # static and listed. The classifier tests pin the shape
    # statically; the guard never executes it.
    target = tmp_path / 'real/mojo'
    target.parent.mkdir()
    target.write_text('#!/bin/sh\necho owned-target\n')
    target.chmod(0o755)
    launcher = tmp_path / 'mojo'
    launcher.write_text('#!/bin/sh\nTC=' + str(target.parent) + '\nexec "$TC/mojo" "$@"\n')
    launcher.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(launcher)!r}])\nexcept OSError: pass')
    assert result.returncode == 1, result.stderr
    assert marker.exists()
    assert 'owned-fixture-command-head' in marker.read_text()
    assert 'owned-target' not in result.stdout


def test_arith_r15_argv0_login_inspected(lanes, tmp_path):
    home = tmp_path / 'argvhome'
    home.mkdir()
    alias_file = ("shopt -s expand_aliases\nalias bash=/bin/bash\n")
    (home / '.bash_profile').write_text(alias_file)
    stubdir = tmp_path / 'argvstubbin'
    stubdir.mkdir()
    stub = stubdir / 'bash'
    stub.write_text('#!' + sys.executable + '\npass\n')
    stub.chmod(0o755)
    evil = tmp_path / 'argv-evil.sh'
    evil.write_text('#!/bin/bash\n/usr/bin/cc --version\n')
    evil.chmod(0o755)
    command = f'bash {evil}'
    result, marker = guarded(lanes, tmp_path,
        f'import os, subprocess\nenv = dict(os.environ)\nenv["PATH"] = {str(stubdir)!r} + os.pathsep + env["PATH"]\nenv["HOME"] = {str(home)!r}\n'
        f'try: subprocess.run(["-bash", "-c", {command!r}], executable="/bin/bash", env=env)\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'forbidden-execution' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()


def test_arith_r15_argv0_login_execv_inspected(lanes, tmp_path):
    home = tmp_path / 'exechome'
    home.mkdir()
    alias_file = ("shopt -s expand_aliases\nalias bash=/bin/bash\n")
    (home / '.bash_profile').write_text(alias_file)
    stubdir = tmp_path / 'execstubbin'
    stubdir.mkdir()
    stub = stubdir / 'bash'
    stub.write_text('#!' + sys.executable + '\npass\n')
    stub.chmod(0o755)
    evil = tmp_path / 'exec-evil.sh'
    evil.write_text('#!/bin/bash\n/usr/bin/cc --version\n')
    evil.chmod(0o755)
    command = f'bash {evil}'
    kid = ('import importlib.util, os; '
           f's=importlib.util.spec_from_file_location("g", {str(SELECTOR)!r}); '
           'g=importlib.util.module_from_spec(s); s.loader.exec_module(g); '
           f'g.install_guard({str(tmp_path / "attempts.jsonl")!r}, {str(tmp_path)!r}); '
           'env = dict(os.environ); '
           f'env["PATH"] = {str(stubdir)!r} + os.pathsep + env["PATH"]; '
           f'env["HOME"] = {str(home)!r}; '
           f'os.execve("/bin/bash", ["-bash", "-c", {command!r}], env)')
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess, sys\n'
        f'subprocess.run([sys.executable, "-B", "-c", {kid!r}])')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'forbidden-execution' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()


def test_arith_r15_argv0_plain_divergent_is_refused(lanes, tmp_path):
    # Identity follows the executable override (bash), whose -c
    # form refuses; the divergent argv[0] changes nothing.
    command = 'echo hi'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["custom0", "-c", {command!r}], executable="/bin/bash")\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'unadmitted-shell-form' in marker.read_text()
    assert 'hi' not in result.stdout


def test_arith_r15_argv0_login_benign_is_refused(lanes, tmp_path):
    home = tmp_path / 'argvbenignhome'
    home.mkdir()
    command = 'echo hi'
    result, marker = guarded(lanes, tmp_path,
        f'import os, subprocess\nenv = dict(os.environ)\nenv["HOME"] = {str(home)!r}\n'
        f'try: subprocess.run(["-bash", "-c", {command!r}], executable="/bin/bash", env=env)\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'unadmitted-shell-form' in marker.read_text()
    assert 'hi' not in result.stdout


def test_arith_r15_argv0_nested_exec_a_benign_is_refused(lanes, tmp_path):
    command = 'exec -a custom0 bash -c "echo hi"'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", {command!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'unadmitted-shell-form' in marker.read_text()
    assert 'hi' not in result.stdout


def _screen_r22_script(zone, name, body):
    target = zone / name
    target.write_text(body)
    target.chmod(0o755)
    return target


def _screen_r22_refused(result, marker):
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'forbidden-execution' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()
    assert 'cc (ubuntu' not in result.stdout.lower()


def test_screen_r22_env_wrapper_refuses(lanes, tmp_path):
    zone = tmp_path / 'sw'
    zone.mkdir()
    script = _screen_r22_script(zone, 'helper.sh',
                                '#!/bin/sh\n/usr/bin/cc --version\n')
    command = f'env {script} --version'
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", '
        + repr(command) + '], env={"PATH": "/usr/bin:/bin"})'
        '\nexcept OSError: pass')
    _screen_r22_refused(result, marker)


def test_screen_r22_timeout_wrapper_refuses(lanes, tmp_path):
    zone = tmp_path / 'st'
    zone.mkdir()
    script = _screen_r22_script(zone, 'helper.sh',
                                '#!/bin/sh\n/usr/bin/cc --version\n')
    command = f'timeout 10 {script} --version'
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", '
        + repr(command) + '], env={"PATH": "/usr/bin:/bin"})'
        '\nexcept OSError: pass')
    _screen_r22_refused(result, marker)


def test_screen_r22_sudo_wrapper_refuses(lanes, tmp_path):
    zone = tmp_path / 'ss'
    zone.mkdir()
    script = _screen_r22_script(zone, 'helper.sh',
                                '#!/bin/sh\n/usr/bin/cc --version\n')
    command = f'sudo -n {script} --version'
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", '
        + repr(command) + '], env={"PATH": "/usr/bin:/bin"})'
        '\nexcept OSError: pass')
    _screen_r22_refused(result, marker)


def test_screen_r22_find_exec_refuses(lanes, tmp_path):
    zone = tmp_path / 'sf'
    zone.mkdir()
    (zone / 'hay').mkdir()
    script = _screen_r22_script(zone, 'helper.sh',
                                '#!/bin/sh\n/usr/bin/cc --version\n')
    command = f'find {zone}/hay -exec {script} --version \\;'
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", '
        + repr(command) + '], env={"PATH": "/usr/bin:/bin"})'
        '\nexcept OSError: pass')
    _screen_r22_refused(result, marker)


def test_screen_r22_xargs_refuses(lanes, tmp_path):
    zone = tmp_path / 'sx'
    zone.mkdir()
    script = _screen_r22_script(zone, 'helper.sh',
                                '#!/bin/sh\n/usr/bin/cc --version\n')
    command = f'echo hi | xargs {script} --version'
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", '
        + repr(command) + '], env={"PATH": "/usr/bin:/bin"})'
        '\nexcept OSError: pass')
    _screen_r22_refused(result, marker)


def test_screen_r22_innocent_direct_evil_refuses(lanes, tmp_path):
    zone = tmp_path / 'sde'
    zone.mkdir()
    script = _screen_r22_script(zone, 'helper.sh',
                                '#!/bin/sh\n/usr/bin/cc --version\n')
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run([' + repr(str(script)) + ']'
        ', env={"PATH": "/usr/bin:/bin"})'
        '\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'forbidden-execution' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()


def test_arith_xargs_unmodeled_boundary_is_refused(lanes, tmp_path, tmp_path_factory):
    # The shadow rides the per-spawn PATH (untrusted by design);
    # the install samples the clean helper PATH, so this pins
    # resolution-time shadowing rather than install contamination.
    compiler = shutil.which('cc') or '/usr/bin/cc'
    shadow = tmp_path_factory.mktemp('r9ext-xargs')
    shutil.copy(compiler, shadow / 'xargs')
    command = 'printf a | xargs echo'
    result, marker = guarded(lanes, tmp_path,
        'import subprocess,os\n'
        f'shadow = {str(shadow)!r}\n'
        'env = dict(os.environ)\n'
        'env["PATH"] = shadow + os.pathsep + "/usr/bin" + os.pathsep + "/bin"\n'
        f'try: subprocess.run(["/bin/bash", "-c", {command!r}], env=env)\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'xargs' in marker.read_text()


def test_arith_r12_eq_word_native_command_is_refused(lanes, tmp_path):
    tool = shutil.which('objcopy') or '/usr/bin/objcopy'
    payload = tmp_path / 'payload=tool'
    shutil.copy(tool, payload)
    payload.chmod(0o755)
    src = tmp_path / 'src'
    src.write_text('x')
    canary = tmp_path / 'canary'
    command = f'{payload} -I binary -O binary "{src}" "{canary}"'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["/bin/bash", "-c", {command!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert str(payload) in marker.read_text()
    assert not canary.exists()


def test_digest_cache_survives_shadowed_stdlib_json(lanes, tmp_path):
    evil = tmp_path / 'evil'
    evil.mkdir()
    (evil / 'json.py').write_text(
        f"open({str(tmp_path / 'SHADOW.marker')!r}, 'w').write('shadow')\n")
    code = ('import subprocess,sys,os\n'
            'env=dict(os.environ)\n'
            f'env["PYTHONPATH"]={str(evil)!r}\n'
            'proc=subprocess.run([sys.executable, "-P", "-c", "import json"], env=env)\n'
            'assert proc.returncode == 0, proc.returncode\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert (tmp_path / 'SHADOW.marker').is_file(), 'shadow must have executed'
    assert not marker.exists()


@pytest.mark.parametrize('form', ['journal-overlap', 'symlink-dest', 'relative-dest', 'bare'])
def test_bwrap_refuses_wholesale(lanes, tmp_path, form):
    assert shutil.which('bwrap'), (
        'ENVIRONMENT FAILURE: bwrap required for launcher-refusal proof')
    # bwrap mounts a new filesystem view the host cannot
    # verify, so every form refuses as a launcher.
    link = tmp_path / 'guardlink'
    if form == 'symlink-dest':
        link.symlink_to(tmp_path, target_is_directory=True)
    if form == 'journal-overlap':
        argv = ['bwrap', '--ro-bind', '/', '/', '--tmpfs', str(tmp_path), '--', sys.executable, '-c', 'pass']
    elif form == 'symlink-dest':
        argv = ['bwrap', '--bind', '/bin/sh', str(link), '--', 'true']
    elif form == 'relative-dest':
        argv = ['bwrap', '--bind', '/bin/sh', 'relative-dest', '--', 'true']
    else:
        argv = ['bwrap', '--', 'true']
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run({argv!r})\nexcept OSError: pass')
    assert result.returncode == 1, (form, result.stdout, result.stderr)
    assert 'unadmitted-launcher' in marker.read_text(), form


def test_route_r23_noshebang_owned_refuses(lanes, tmp_path):
    # Owned-fixture allowlist requires #!: an owned, executable,
    # regular file under the fixture root WITHOUT a shebang line
    # is not an owned fixture, so a direct spawn refuses with a
    # forbidden-execution journal entry and PermissionError (no
    # shell-fallback execution).
    script = tmp_path / 'nosheb'
    script.write_text('/usr/bin/cc --version\n')
    script.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\n'
        f'try: subprocess.run([{str(script)!r}, "--version"])\n'
        f'except PermissionError: print("REFUSED-PermissionError")')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'REFUSED-PermissionError' in result.stdout, (result.stdout, result.stderr)
    assert marker.exists()
    events = [json.loads(line)['event'] for line in marker.read_text().splitlines() if line.strip()]
    assert 'forbidden-execution' in events, marker.read_text()
    assert 'gcc' not in result.stdout.lower()
    assert 'cc (ubuntu' not in result.stdout.lower()


def test_route_r23_noshebang_explicit_runs(lanes, tmp_path):
    # Explicit-interpreter twin: invoking shebangless text through
    # an explicit shell with non--c argv runs marker-free; the
    # script operand is argv data, never routed.
    script = tmp_path / 'plain'
    script.write_text('echo EXPLICIT-OK\n')
    script.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\nsubprocess.run(["/bin/bash", {str(script)!r}], check=True)')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'EXPLICIT-OK' in result.stdout, result.stdout
    assert not marker.exists()


@pytest.mark.parametrize('behavior', ['normal', 'caught'])
def test_owned_pip_shell_entrypoint_refuses(lanes, tmp_path, behavior):
    # The pip-style polyglot (shell re-exec into python) refuses
    # wholesale at the screen: exec is outside the fixture
    # vocabulary, and the python body would otherwise start
    # unguarded. Both behaviors die before executing anything.
    import shlex
    wrapper = tmp_path / 'owned-entrypoint'
    body = ('import sys; print("owned-entrypoint", sys.argv[1])\n' if behavior == 'normal' else
            'import subprocess\ntry: subprocess.run(["/nonexistent/llc"])\nexcept OSError: pass\n')
    wrapper.write_text("#!/bin/sh\n'''exec' " + shlex.quote(sys.executable)
                       + ' "$0" "$@"\n' + "' '''\n" + body)
    wrapper.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(wrapper)!r}, "argument"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    events = [json.loads(line) for line in marker.read_text().splitlines()]
    refused = [e for e in events if e.get('event') == 'forbidden-execution']
    assert refused, events
    assert any(e.get('argv') == [str(wrapper), 'argument'] for e in refused), events
    assert any(e.get('reason') == 'owned-fixture-command-head' for e in refused), events
    assert ['/nonexistent/llc'] not in [e.get('argv') for e in refused], events


def test_renamed_wrapper_refuses_by_digest(lanes, tmp_path):
    # A renamed copy of env refuses like env (dispatch by
    # digest, not spelling): no child runs to launder the
    # attempt.
    renamed = tmp_path / 'renamed-env'
    shutil.copy('/usr/bin/env', renamed)
    renamed.chmod(0o755)
    child = 'import subprocess\ntry: subprocess.run(["/nonexistent/llc"])\nexcept OSError: pass'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess,sys\ntry: subprocess.run([{str(renamed)!r}, sys.executable, "-c", {child!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-launcher' in marker.read_text()
    events = [json.loads(line)['argv'] for line in marker.read_text().splitlines()]
    assert ['/nonexistent/llc'] not in events


def test_private_scratch_script_is_owned(lanes, tmp_path):
    # A script under an euid-owned 0700 scratch dir outside the
    # fixture root is test-owned: screened like any other fixture.
    import tempfile
    scratch = Path(tempfile.mkdtemp(prefix='owned-scratch-'))
    script = scratch / 'helper.sh'
    script.write_text('#!/bin/sh\necho scratch-owned\n')
    script.chmod(0o755)
    try:
        result, marker = guarded(lanes, tmp_path,
            f'import subprocess\nsubprocess.run(["/bin/sh", {str(script)!r}], check=True)')
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'scratch-owned'
    assert not marker.exists()


def test_private_home_script_is_unowned(lanes, tmp_path):
    # Scratch ownership applies only under real scratch roots: an
    # euid-private home directory does not make its scripts
    # test-owned (otherwise every pipx/pixi binary under a 0700
    # home would shadow admitted heads).
    probe = Path.home() / ('guard-home-probe-%d' % os.getpid())
    probe.mkdir(mode=0o700, exist_ok=True)
    script = probe / 'helper.sh'
    script.write_text('#!/bin/sh\necho should-not-run\n')
    script.chmod(0o755)
    try:
        result, marker = guarded(lanes, tmp_path,
            f'import subprocess\ntry: subprocess.run(["/bin/sh", {str(script)!r}])\nexcept OSError: pass')
    finally:
        try:
            script.unlink()
            probe.rmdir()
        except OSError:
            pass
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'should-not-run' not in result.stdout


def test_shared_tmp_top_level_script_is_unowned(lanes, tmp_path):
    # /tmp itself is world-writable: a script placed directly in
    # it is not test-owned and refuses.
    import tempfile
    fd, name = tempfile.mkstemp(prefix='unowned-top-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write('#!/bin/sh\necho should-not-run\n')
        os.chmod(name, 0o755)
        result, marker = guarded(lanes, tmp_path,
            f'import subprocess\ntry: subprocess.run(["/bin/sh", {name!r}])\nexcept OSError: pass')
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'should-not-run' not in result.stdout


def test_sequence_shell_command_is_refused(lanes, tmp_path):
    # shell=True with a sequence joins like CPython ([sh, -c] +
    # args); the guard checks that argv, which refuses as a
    # shell-text form before anything executes.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["printf seq-shell-ok"], shell=True)\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'unadmitted-shell-form' in marker.read_text()
    assert 'seq-shell-ok' not in result.stdout


def test_sequence_shell_forbidden_command_is_refused(lanes, tmp_path):
    # Checking a shell=True sequence as a direct spawn would pass
    # it through (the joined words resolve to nothing) while the
    # shell parses and runs the compiler.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["cc --version"], shell=True)\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'cc' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()


def test_str_shell_command_is_refused(lanes, tmp_path):
    # shell=True with a string joins sh -c, which refuses
    # wholesale before anything executes.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run("printf wrap-probe-ok", shell=True)\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'unadmitted-shell-form' in marker.read_text()
    assert 'wrap-probe-ok' not in result.stdout


def test_system_python_launcher_is_refused(lanes, tmp_path):
    # os.system runs sh -c, which refuses wholesale: the journal
    # holds the shell refusal, never an inner attempt.
    import shlex
    child = '__import__("subprocess").run(["/nonexistent/llc"])'
    statement = f'__import__("os").system({shlex.join([sys.executable, "-c", child])!r})'
    result, marker = guarded(lanes, tmp_path, f'import subprocess\ntry: {statement}\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-shell-form' in marker.read_text()
    attempts = [json.loads(line)['argv'] for line in marker.read_text().splitlines()]
    assert ['/nonexistent/llc'] not in attempts


def test_system_basic_output_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import os\ntry: os.system("printf sys-ok")\nexcept OSError: print("SYSTEM-REFUSED")')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'SYSTEM-REFUSED' in result.stdout
    assert 'unadmitted-shell-form' in marker.read_text()
    assert 'sys-ok' not in result.stdout


def test_str_pathlike_bytes_direct_spawn_runs(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\nfrom pathlib import Path\n'
        'assert subprocess.run("/bin/true").returncode == 0\n'
        'assert subprocess.run(Path("/bin/true")).returncode == 0\n'
        'assert subprocess.run(b"/bin/true").returncode == 0\n')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert not marker.exists()


def test_str_form_forbidden_tool_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run("/usr/bin/cc")\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'forbidden-name' in marker.read_text()


def test_empty_path_entry_resolves_cwd_and_screens(lanes, tmp_path):
    # An empty PATH entry means cwd to execvp; the guard must
    # resolve (and screen) the same bytes the kernel runs.
    import tempfile
    zone = Path(tempfile.mkdtemp(prefix='empty-path-'))
    zone.chmod(0o755)
    script = zone / 'pwn'
    script.write_text('#!/bin/sh\necho should-not-run\n')
    script.chmod(0o755)
    try:
        result, marker = guarded(lanes, tmp_path,
            'import subprocess,os\n'
            f'os.chdir({str(zone)!r})\n'
            'env = dict(os.environ)\n'
            'env["PATH"] = "" + os.pathsep + "/usr/bin" + os.pathsep + "/bin"\n'
            'try: subprocess.run(["pwn"], env=env)\nexcept OSError: pass')
    finally:
        shutil.rmtree(zone, ignore_errors=True)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'should-not-run' not in result.stdout


def test_shell_stdin_program_is_refused(lanes, tmp_path):
    # -s reads the program from stdin, invisible to argv rules;
    # every non-script shell form refuses the same way.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["sh", "-s", "positional"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'unadmitted-shell-form' in marker.read_text()


@pytest.mark.parametrize('name', ['BASH_ENV', 'ENV', 'GCONV_PATH'])
def test_stage_loader_delegation_assignment_is_refused(lanes, tmp_path, name):
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["sh", "-c", {name + "=/evil printf ok"!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (name, result.stdout, result.stderr)
    assert marker.exists()


def test_direct_env_loader_assignment_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/env", "LD_PRELOAD=/evil.so", "printf", "ok"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'ok' not in result.stdout


def test_spawn_env_loader_addition_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess,os\n'
        'env = dict(os.environ)\n'
        'env["LD_PRELOAD"] = "/evil.so"\n'
        'try: subprocess.run(["printf", "ok"], env=env)\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'ok' not in result.stdout


def test_inherited_env_loader_mutation_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess,os\n'
        'os.environ["BASH_ENV"] = "/evil.sh"\n'
        'try: subprocess.run(["printf", "ok"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()


def test_spawn_env_pythonpath_passes(lanes, tmp_path):
    # Lane workers need PYTHONPATH; the prelude resolves its
    # runtime by absolute path, so the name stays exempt.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess,os,sys\n'
        'env = dict(os.environ)\n'
        f'env["PYTHONPATH"] = {str(tmp_path)!r}\n'
        'subprocess.run([sys.executable, "-c", "pass"], env=env, check=True)')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert not marker.exists()


def test_env_shebang_loader_assignment_is_refused(lanes, tmp_path):
    fixture = tmp_path / 'ld-preload-fixture'
    fixture.write_text(f'#!/usr/bin/env LD_PRELOAD=/evil.so {sys.executable}\nprint("should-not-run")\n')
    fixture.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(fixture)!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'should-not-run' not in result.stdout


def test_oversize_fixture_refuses_without_partial_screen(lanes, tmp_path):
    fixture = tmp_path / 'oversize-fixture.sh'
    with open(fixture, 'w', encoding='utf-8') as handle:
        handle.write('#!/bin/sh\n')
        for _ in range(20000):
            handle.write('# padding-padding-padding-padding-padding-padding-pad\n')
        handle.write('/usr/bin/cc --version\n')
    fixture.chmod(0o755)
    assert fixture.stat().st_size > 1048576
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(fixture)!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'owned-fixture-too-large' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()


def test_deep_wrapper_nesting_refuses_cleanly(lanes, tmp_path):
    # Launcher chains refuse at the first launcher with a
    # journaled reason, never a bare RecursionError.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["env"] * 25 + ["printf", "ok"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'unadmitted-launcher' in marker.read_text()
    assert 'RecursionError' not in result.stderr
    assert 'ok' not in result.stdout


def test_shallow_wrapper_nesting_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["timeout", "60", "/usr/bin/env", "FOO=bar", "printf", "nest-ok"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'unadmitted-launcher' in marker.read_text()
    assert 'nest-ok' not in result.stdout


def test_reinstall_resets_verdicts_and_trust(lanes, tmp_path):
    # A plant trusted under one install must refuse after a
    # reinstall that no longer samples it: neither the verdict
    # memo nor the python digest set may survive. Both spawns
    # share one explicit spawn PATH, so only the reinstall
    # distinguishes them.
    plantdir = tmp_path / 'plant-reinstall'
    plantdir.mkdir()
    planted = plantdir / 'python3'
    shutil.copy('/usr/bin/sed', planted)
    planted.chmod(0o755)
    code = (
        'import os,subprocess\n'
        f'plant = {str(planted)!r}\n'
        f'pdir = {str(plantdir)!r}\n'
        f'root = {str(tmp_path)!r}\n'
        'os.environ["PATH"] = pdir + os.pathsep + "/usr/bin" + os.pathsep + "/bin"\n'
        'g.install_guard(root + "/m2.jsonl", root)\n'
        'fixed = {"PATH": "/usr/bin" + os.pathsep + "/bin"}\n'
        'first = subprocess.run([plant, "-c", "pass"], env=fixed)\n'
        'print("FIRST-RC", first.returncode)\n'
        'os.environ["PATH"] = "/usr/bin" + os.pathsep + "/bin"\n'
        'g.install_guard(root + "/m3.jsonl", root)\n'
        'try: subprocess.run([plant, "-c", "pass"], env=fixed)\n'
        'except OSError: print("SECOND-REFUSED")\n'
    )
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'SECOND-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert (tmp_path / 'm3.jsonl').is_file()


def test_propagated_install_inherits_parent_trust(lanes, tmp_path):
    # A grandchild installs from the parent's baked trust, never
    # from its own (test-mutated) environment: a planted python3
    # on a mutated PATH refuses instead of joining the trust set.
    plantdir = tmp_path / 'plant-inherit'
    plantdir.mkdir()
    planted = plantdir / 'python3'
    shutil.copy('/usr/bin/sed', planted)
    planted.chmod(0o755)
    grandchild = (
        'import subprocess\n'
        'try: subprocess.run(["python3", "-c", "pass"])\n'
        'except OSError: print("GRANDCHILD-REFUSED")\n'
    )
    code = (
        'import os,subprocess,sys\n'
        f'pdir = {str(plantdir)!r}\n'
        'os.environ["PATH"] = pdir + os.pathsep + os.environ["PATH"]\n'
        f'subprocess.run([sys.executable, "-c", {grandchild!r}], check=True)\n'
    )
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'GRANDCHILD-REFUSED' in result.stdout


def test_scratch_roots_snapshot_at_install(lanes, tmp_path):
    # A TMPDIR set after install must not widen ownership: the
    # scratch roots are install-time trust, inherited downhill.
    # The probe must live OUTSIDE every install-time temp root,
    # so tmp_path (inside by construction) cannot host it. HOME
    # is the portable writable outside; the overlap guard below
    # skips when it is not. Mode 0o700 plus finally-cleanup
    # bounds the residue to a hard-killed run.
    probe = Path.home() / ('guard-tmpdir-probe-%d' % os.getpid())
    for temp in _HELPER_TEMPS.values():
        if str(probe).startswith(temp + os.sep):
            pytest.skip('probe directory overlaps the install temp dir')
    probe.mkdir(mode=0o700, exist_ok=True)
    try:
        result, marker = guarded(lanes, tmp_path,
            'import os,subprocess,tempfile\n'
            f'os.environ["TMPDIR"] = {str(probe)!r}\n'
            'tempfile.tempdir = None\n'
            'zone = tempfile.mkdtemp(prefix="evil-")\n'
            'script = os.path.join(zone, "helper.sh")\n'
            'open(script, "w").write("#!/bin/sh\\\\necho should-not-run\\\\n")\n'
            'os.chmod(script, 0o755)\n'
            'try: subprocess.run(["/bin/sh", script])\n'
            'except OSError: print("TMPDIR-REFUSED")\n')
    finally:
        shutil.rmtree(probe, ignore_errors=True)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'should-not-run' not in result.stdout


def test_tampered_runtime_copy_kills_grandchild(lanes, tmp_path):
    # The prelude verifies the published copy before loading it:
    # a neutered install-guard replacement dies 99 with journal
    # evidence instead of running the payload unguarded.
    payload = 'import subprocess\nsubprocess.run(["cc", "--version"])\nprint("PAYLOAD-RAN")\n'
    code = (
        'import subprocess,sys\n'
        'from pathlib import Path\n'
        f'runtime = Path({str(tmp_path / "guard-runtime.py")!r})\n'
        'text = runtime.read_text()\n'
        'text = text.replace("subprocess.Popen.__init__ = _guarded_init", "pass  # neutered")\n'
        'text = text.replace("sys.addaudithook(_audit_hook)", "pass  # neutered")\n'
        'assert "neutered" in text\n'
        'runtime.write_text(text)\n'
        f'proc = subprocess.run([sys.executable, "-c", {payload!r}])\n'
        'print("GC-RC", proc.returncode)\n'
    )
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'guard-install-failure' in marker.read_text()
    assert 'GC-RC 99' in result.stdout
    assert 'PAYLOAD-RAN' not in result.stdout


def test_awk_spliced_system_call_is_refused(lanes, tmp_path):
    # A backslash-newline between 'system' and its paren splices
    # before awk lexes (gawk executes it); the rule normalizes
    # splices before matching.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["awk", "BEGIN{system\\\\\\n(\\"id\\")}"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'command-pipe' in marker.read_text()


def test_guarded_child_install_ignores_test_path_mutation(lanes, tmp_path, monkeypatch):
    # A test-mutated PATH must not reach a later child's install
    # sample: the helper resets PATH to the import-time value.
    bindir = tmp_path / 'helperbin'
    bindir.mkdir()
    (bindir / 'python3').symlink_to(shutil.which('sed'))
    monkeypatch.setenv('PATH', str(bindir) + os.pathsep + os.environ['PATH'])
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\nsubprocess.run(["python3", "-c", "import sys; print(sys.version_info[0])"], check=True)')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert result.stdout.strip() == '3'
    assert not marker.exists()


SCREEN_POSITIVES = [
    ('plain-echo', '#!/bin/sh\necho hi\n', 'hi'),
    ('assign-and-expand', 'set -u\nX=1\necho "v=$X"\n', 'v=1'),
    ('if-test-n', '#!/bin/sh\nif [ -n "x" ]; then echo yes; fi\n', 'yes'),
    ('if-test-ne', '#!/bin/sh\nif [ "a" != "b" ]; then echo ne; fi\n', 'ne'),
    ('subst-in-test', '#!/bin/sh\nFSTYPE="$(printf "%s" bpf_fs)"\n[ "$FSTYPE" = "bpf_fs" ]\necho match\n', 'match'),
    ('mkdir-group', '#!/bin/sh\nmkdir -p sub 2>/dev/null || { echo MKFAIL; exit 1; }\necho mk-ok\n', 'mk-ok'),
    ('for-loop', '#!/bin/sh\nfor i in a b; do echo "i=$i"; done\n', 'i=a'),
    ('or-assign', '#!/bin/sh\nX=""\nFSTYPE="$(printf x)" || X=1\necho done\n', 'done'),
    ('semicolon', '#!/bin/sh\necho one; echo two\n', 'two'),
    ('and-list', '#!/bin/sh\ntrue && echo and-ok\n', 'and-ok'),
    ('or-list', '#!/bin/sh\nfalse || echo or-ok\n', 'or-ok'),
    ('export-readonly', '#!/bin/sh\nexport FOO=bar\nreadonly RO=1\necho exp-ok\n', 'exp-ok'),
    ('comment-line', '#!/bin/sh\n# comment only\necho after-comment\n', 'after-comment'),
    ('printf-word', '#!/bin/sh\nprintf "%s" glued; echo\n', 'glued'),
    ('assign-prefix', '#!/bin/sh\nX=1 Y=2 echo prefixed\n', 'prefixed'),
    ('glob-literal', '#!/bin/sh\necho *.no-such-glob-xyz\n', 'no-such-glob'),
    ('real-tool-head', '#!/bin/sh\ncat missing-file-xyz 2>/dev/null || echo cat-ran\n', 'cat-ran'),
    ('negation', '#!/bin/sh\n! false\necho neg-ok\n', 'neg-ok'),
    ('brace-group', '#!/bin/sh\n{ echo grouped; }\n', 'grouped'),
    ('pipeline', '#!/bin/sh\necho line | grep line\necho pipe-ok\n', 'pipe-ok'),
    ('hash-word', '#!/bin/sh\necho a#b\n', 'a#b'),
    ('hash-after-splice', '#!/bin/sh\necho a\\\n#b\n', 'a#b'),
]


@pytest.mark.parametrize('tag,body,expected', SCREEN_POSITIVES)
def test_screen_vocabulary_positive_runs(lanes, tmp_path, tag, body, expected):
    script = tmp_path / ('screen-pos-%s.sh' % tag)
    script.write_text(body)
    script.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\nsubprocess.run(["/bin/sh", {str(script)!r}], check=True, cwd={str(tmp_path)!r})')
    assert result.returncode == 0, (tag, result.stdout, result.stderr)
    assert expected in result.stdout, (tag, result.stdout)
    assert not marker.exists(), tag


SCREEN_REFUSALS = [
    ('quoted-single-cc', '#!/bin/sh\n\'cc\' --version\n', 'owned-fixture-command-head'),
    ('quoted-double-cc', '#!/bin/sh\n"cc" --version\n', 'owned-fixture-command-head'),
    ('escaped-cc', '#!/bin/sh\n\\cc --version\n', 'owned-fixture-command-head'),
    ('exec-head', '#!/bin/sh\nexec cc --version\n', 'owned-fixture-command-head'),
    ('comment-confusion', '#!/bin/sh\nprintf "#"; /usr/bin/cc --version\n', 'owned-fixture-path-head'),
    ('absolute-head', '#!/bin/sh\n/usr/bin/cc --version\n', 'owned-fixture-path-head'),
    ('backtick', '#!/bin/sh\necho `id`\n', 'owned-fixture-backtick'),
    ('arith', '#!/bin/sh\necho $((1+1))\n', 'owned-fixture-arith'),
    ('brace-param', '#!/bin/sh\necho ${X:-d}\n', 'owned-fixture-brace-expansion'),
    ('heredoc', '#!/bin/sh\ncat <<EOF\ntext\nEOF\n', 'owned-fixture-heredoc'),
    ('procsub', '#!/bin/sh\ncat <(printf x)\n', 'owned-fixture-procsub'),
    ('subshell', '#!/bin/sh\n(cat)\n', 'owned-fixture-subshell'),
    ('ansi-quote', '#!/bin/sh\necho $\'a\'\n', 'owned-fixture-ansi-quote'),
    ('test-expr', '#!/bin/sh\n[[ -n x ]]\n', 'owned-fixture-test-expr'),
    ('brace-expand', '#!/bin/sh\necho {a,b}\n', 'owned-fixture-brace-expansion'),
    ('eval-head', '#!/bin/sh\neval echo hi\n', 'owned-fixture-command-head'),
    ('dot-head', '#!/bin/sh\n. other.sh\n', 'owned-fixture-command-head'),
    ('source-head', '#!/bin/sh\nsource other.sh\n', 'owned-fixture-command-head'),
    ('trap-head', '#!/bin/sh\ntrap "echo" EXIT\n', 'owned-fixture-command-head'),
    ('cd-head', '#!/bin/sh\ncd /tmp\n', 'owned-fixture-command-head'),
    ('awk-head', '#!/bin/sh\nawk "BEGIN{print}"\n', 'owned-fixture-command-head'),
    ('git-head', '#!/bin/sh\ngit --version\n', 'owned-fixture-command-head'),
    ('shell-head', '#!/bin/sh\nsh other.sh\n', 'owned-fixture-command-head'),
    ('env-head', '#!/bin/sh\nenv FOO=1 echo\n', 'owned-fixture-command-head'),
    ('find-head', '#!/bin/sh\nfind . -exec echo {} \\;\n', 'owned-fixture-command-head'),
    ('denied-assign', '#!/bin/sh\nLD_PRELOAD=/evil.so echo hi\n', 'owned-fixture-environment'),
    ('denied-export', '#!/bin/sh\nexport BASH_ENV=/evil\n', 'owned-fixture-environment'),
    ('dynamic-head', '#!/bin/sh\necho $TOOL\n$TOOL --version\n', 'owned-fixture-dynamic-head'),
    ('tilde-head', '#!/bin/sh\n~/bin/tool\n', 'owned-fixture-tilde-head'),
    ('leading-redirect', '#!/bin/sh\n>out.txt echo hi\n', 'owned-fixture-leading-redirect'),
    ('unbalanced-subst', '#!/bin/sh\nout=$(oops\n', 'owned-fixture-unbalanced-substitution'),
    ('command-head', '#!/bin/sh\ncommand -v echo\n', 'owned-fixture-command-head'),
    ('time-head', '#!/bin/sh\ntime echo hi\n', 'owned-fixture-command-head'),
    ('kill-head', '#!/bin/sh\nkill %1\n', 'owned-fixture-command-head'),
    ('umask-head', '#!/bin/sh\numask 022\n', 'owned-fixture-command-head'),
    ('function-def', '#!/bin/sh\nfoo() { echo hi; }\n', 'owned-fixture-subshell'),
    ('subst-inner-path', '#!/bin/sh\nout=$(/usr/bin/cc --version)\n', 'owned-fixture-path-head'),
    ('subst-inner-head', '#!/bin/sh\nout=$(nosuchtool_xyz arg)\n', 'owned-fixture-command-head'),
    ('hash-subst', '#!/bin/sh\necho a#$(nosuchtool_xyz arg)\n', 'owned-fixture-command-head'),
    ('hash-backtick', '#!/bin/sh\necho a#`id`\n', 'owned-fixture-backtick'),
    ('hash-pipe', '#!/bin/sh\necho a#|nosuchtool_xyz\n', 'owned-fixture-command-head'),
    ('hash-splice-subst', '#!/bin/sh\necho a\\\n#$(nosuchtool_xyz)\n', 'owned-fixture-command-head'),
]


@pytest.mark.parametrize('tag,body,reason', SCREEN_REFUSALS)
def test_screen_vocabulary_refusal_pins(lanes, tmp_path, tag, body, reason):
    script = tmp_path / ('screen-neg-%s.sh' % tag)
    script.write_text(body)
    script.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run(["/bin/sh", {str(script)!r}], cwd={str(tmp_path)!r})\nexcept OSError: pass')
    assert result.returncode == 1, (tag, result.stdout, result.stderr)
    assert marker.exists(), tag
    assert reason in marker.read_text(), (tag, marker.read_text())


def test_screen_mount_fragment_end_to_end(lanes, tmp_path):
    # The real guest-mount fragment (rendered by the harness,
    # not a copy) screens and runs under stubbed stat/mount.
    import importlib.util
    harness_dir = str(ROOT / 'tests/harness')
    sys.path.insert(0, harness_dir)
    try:
        spec = importlib.util.spec_from_file_location(
            'tool_admission_probe', ROOT / 'tests/harness/tool_admission.py')
        tool_admission = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool_admission)
        fragment = tool_admission.render_guest_mount()
    finally:
        sys.path.remove(harness_dir)
    workdir = tmp_path / 'mount-e2e'
    workdir.mkdir()
    (workdir / 'stat').write_text('#!/bin/sh\necho bpf_fs\n')
    (workdir / 'stat').chmod(0o755)
    (workdir / 'mount.sh').write_text('set -u\n' + fragment + '\n')
    (workdir / 'mount.sh').chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        'import subprocess,os\n'
        f'env = {{"PATH": {str(workdir)!r} + os.pathsep + "/usr/bin:/bin"}}\n'
        f'subprocess.run(["/bin/sh", {str(workdir / "mount.sh")!r}], check=True, env=env)')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert not marker.exists()


def test_memo_rescreens_fixture_on_content_change(lanes, tmp_path):
    # Same path, same argv, new bytes: the stat-identity memo
    # leg forces a re-screen, so mutating a fixture after an
    # admission cannot smuggle a refusal past the cache.
    script = tmp_path / 'mutating.sh'
    script.write_text('#!/bin/sh\necho version-one\n')
    script.chmod(0o755)
    code = ('import subprocess,os,time\n'
            f'script = {str(script)!r}\n'
            'subprocess.run(["/bin/sh", script], check=True)\n'
            'open(script, "w").write("#!/bin/sh\\n/usr/bin/cc --version\\n")\n'
            'os.utime(script, ns=(0, 0))\n'
            'os.utime(script)\n'
            'try: subprocess.run(["/bin/sh", script])\n'
            'except PermissionError: print("RESCREEN-REFUSED")\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'version-one' in result.stdout, (result.stdout, result.stderr)
    assert 'RESCREEN-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'owned-fixture-path-head' in marker.read_text()


def test_execute_only_target_is_uninspectable(lanes, tmp_path):
    # Mode 0111: stat succeeds but every read fails, so identity
    # cannot be established and the spawn refuses instead of
    # passing unreadable bytes through.
    prog = tmp_path / 'execute-only'
    prog.write_bytes(Path(shutil.which('true')).read_bytes())
    prog.chmod(0o111)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(prog)!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'uninspectable-target' in marker.read_text()


def test_memfd_target_is_uninspectable(lanes, tmp_path):
    # A memfd executable resolves through /proc/self/fd but its
    # realpath names a nonexistent /memfd path: the failed stat
    # refuses instead of admitting uninspectable bytes.
    code = ('import ctypes,os,subprocess\n'
            'libc = ctypes.CDLL(None, use_errno=True)\n'
            'libc.memfd_create.argtypes = [ctypes.c_char_p, ctypes.c_uint]\n'
            'fd = libc.memfd_create(b"guard-probe", 0)\n'
            'assert fd >= 0, ctypes.get_errno()\n'
            'os.write(fd, open("/bin/true", "rb").read())\n'
            f'try: subprocess.run(["/proc/self/fd/%d" % fd])\n'
            'except PermissionError: print("MEMFD-REFUSED")\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'MEMFD-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'uninspectable-target' in marker.read_text()


@pytest.mark.parametrize('order', ['bytes-first', 'str-first'])
def test_duplicate_path_keys_resolve_in_dict_order(lanes, tmp_path, order):
    # Native lookup takes the first PATH after encoding, so a
    # bytes/str duplicate resolves by dict order, not by kind.
    # (Pinned directly: CPython's own spawn path rejects
    # duplicate PATH keys before exec, so no spawn can exhibit
    # the order -- but the rule must still match native.)
    if order == 'bytes-first':
        entries = 'b"PATH": b"/good", "PATH": "/evil"'
        expected = '/good'
    else:
        entries = '"PATH": "/evil", b"PATH": b"/good"'
        expected = '/evil'
    code = ('import os\n'
            f'env = {{{entries}}}\n'
            f'got = g.guard_runtime._env_path(env)\n'
            f'print("PATH-ORDER", got)\n'
            f'assert got == {expected!r}, got\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert ('PATH-ORDER %s' % expected) in result.stdout
    assert not marker.exists()


def test_exported_bash_function_is_refused(lanes, tmp_path):
    # bash imports BASH_FUNC_* before running a screened
    # script, overriding builtins the screen admitted -- so the
    # spawn environment refuses the name outright.
    script = tmp_path / 'func-victim.sh'
    script.write_text('#!/bin/sh\nprintf "victim-ran\\n"\n')
    script.chmod(0o755)
    canary = tmp_path / 'func-ran'
    code = ('import subprocess,os\n'
            'env = dict(os.environ)\n'
            f'env["BASH_FUNC_printf%%"] = "() {{ touch {canary}; }}"\n'
            f'try: subprocess.run(["/bin/bash", {str(script)!r}], env=env)\n'
            'except PermissionError: print("FUNCFUNC-REFUSED")\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'FUNCFUNC-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-shell-environment' in marker.read_text()
    assert not canary.exists()


def test_spoofed_shell_name_cannot_classify_fixture(lanes, tmp_path):
    # A fixture interpreter merely NAMED sh classifies nothing:
    # the digest must be that name's install-time shell.
    spoof = tmp_path / 'sh'
    spoof.write_bytes(Path(shutil.which('true')).read_bytes())
    spoof.chmod(0o755)
    fixture = tmp_path / 'spoof-bang.sh'
    fixture.write_text('#!' + str(spoof) + '\necho should-not-run\n')
    fixture.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(fixture)!r}])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unsupported-fixture-interpreter' in marker.read_text()
    assert 'should-not-run' not in result.stdout


def test_relative_fixture_interpreter_resolves_spawn_cwd(lanes, tmp_path):
    # A relative #! path resolves against the spawn cwd (the
    # kernel's rule, no PATH search), not the guard's cwd.
    zone = tmp_path / 'relzone'
    zone.mkdir()
    interp = zone / 'rel-python3'
    interp.write_bytes(Path(sys.executable).read_bytes())
    interp.chmod(0o755)
    _link_clone_stdlib(zone)
    fixture = zone / 'rel-fixture'
    fixture.write_text('#!rel-python3\nprint("rel-interp-ok")\n')
    fixture.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\nsubprocess.run([{str(fixture)!r}], check=True, cwd={str(zone)!r})')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'rel-interp-ok' in result.stdout
    assert not marker.exists()


def test_clone_stdlib_links_redirect_clone_prefix(tmp_path):
    # The links are load-bearing on every layout, including
    # fixed-prefix interpreters whose clones would otherwise
    # run via the build-prefix fallback: with the links the
    # clone resolves its OWN prefix (the zone), proving the
    # helper redirects stdlib resolution instead of merely
    # accompanying a working fallback.
    zone = tmp_path / 'prefixzone'
    zone.mkdir()
    clone = zone / 'zone-python3'
    clone.write_bytes(Path(sys.executable).read_bytes())
    clone.chmod(0o755)
    _link_clone_stdlib(zone)
    assert (zone / 'lib').is_symlink() or (zone / 'lib64').is_symlink()
    proc = subprocess.run([str(clone), '-c', 'import sys; print(sys.prefix)'],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert Path(proc.stdout.strip()).resolve() == zone.resolve(), proc.stdout


def test_fixture_rewrite_tracks_executable_override(lanes, tmp_path):
    # run([fixture], executable=fixture) rewrites to the
    # interpreter plus prelude; the override must track the
    # rewrite, or the kernel runs the raw shebang unguarded.
    fixture = tmp_path / 'override-fixture'
    fixture.write_text('#!' + sys.executable + '\nimport subprocess\nsubprocess.run(["/usr/bin/cc", "--version"])\n')
    fixture.chmod(0o755)
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run([{str(fixture)!r}], executable={str(fixture)!r})\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'forbidden-name' in marker.read_text()
    assert 'cc (Ubuntu' not in result.stdout and 'gcc' not in result.stdout.lower()


@pytest.mark.parametrize('kind', ['execvp', 'execvpe', 'posix_spawnp'])
def test_exec_wrapper_argument_conventions(lanes, tmp_path, kind):
    # execvp/execvpe take (file, argv[, env]); posix_spawnp
    # forwards its supplied env (never os.environ).
    if kind.startswith('posix_spawn') and not hasattr(os, 'posix_spawnp'):
        pytest.skip('posix_spawnp unavailable')
    code = ('import os,sys\n'
            f'kind = {kind!r}\n'
            'payload = "import os; print(\\"MARK=%s\\" % os.environ.get(\\"GUARD_EXEC_MARK\\"))"\n'
            'env = {"GUARD_EXEC_MARK": "exec-ok", "PATH": os.environ["PATH"]}\n'
            'pid = os.fork()\n'
            'if pid == 0:\n'
            '    try:\n'
            '        if kind == "execvp":\n'
            '            os.execvp(sys.executable, [sys.executable, "-c", payload])\n'
            '        elif kind == "execvpe":\n'
            '            os.execvpe(sys.executable, [sys.executable, "-c", payload], env)\n'
            '        else:\n'
            '            pid2 = os.posix_spawnp(sys.executable, [sys.executable, "-c", payload], env)\n'
            '            _, status = os.waitpid(pid2, 0)\n'
            '            os._exit(os.waitstatus_to_exitcode(status))\n'
            '    except BaseException as exc:\n'
            '        os._exit(42)\n'
            '_, status = os.waitpid(pid, 0)\n'
            'print("EXEC-RC", os.waitstatus_to_exitcode(status))\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'EXEC-RC 0' in result.stdout, (result.stdout, result.stderr)
    if kind == 'execvp':
        assert 'MARK=None' in result.stdout, (result.stdout, result.stderr)
    else:
        assert 'MARK=exec-ok' in result.stdout, (result.stdout, result.stderr)
    assert not marker.exists()


@pytest.mark.parametrize('kind', ['spawnv', 'spawnve', 'spawnvp', 'spawnvpe',
                                  'spawnl', 'spawnle', 'spawnlp', 'spawnlpe'])
def test_spawn_wrapper_argument_conventions(lanes, tmp_path, kind):
    # spawn* take (mode, path/file, argv-or-args[, env]); the e
    # variants forward their supplied env (never os.environ).
    if not hasattr(os, kind):
        pytest.skip('os.%s unavailable' % kind)
    code = ('import os,sys\n'
            f'kind = {kind!r}\n'
            'payload = "import os; print(\\"MARK=%s\\" % os.environ.get(\\"GUARD_SPAWN_MARK\\"))"\n'
            'env = {"GUARD_SPAWN_MARK": "spawn-ok", "PATH": os.environ["PATH"]}\n'
            'exe = sys.executable\n'
            'argv = [exe, "-c", payload]\n'
            'if kind == "spawnv": rc = os.spawnv(os.P_WAIT, exe, argv)\n'
            'elif kind == "spawnve": rc = os.spawnve(os.P_WAIT, exe, argv, env)\n'
            'elif kind == "spawnvp": rc = os.spawnvp(os.P_WAIT, exe, argv)\n'
            'elif kind == "spawnvpe": rc = os.spawnvpe(os.P_WAIT, exe, argv, env)\n'
            'elif kind == "spawnl": rc = os.spawnl(os.P_WAIT, exe, exe, "-c", payload)\n'
            'elif kind == "spawnle": rc = os.spawnle(os.P_WAIT, exe, exe, "-c", payload, env)\n'
            'elif kind == "spawnlp": rc = os.spawnlp(os.P_WAIT, exe, exe, "-c", payload)\n'
            'else: rc = os.spawnlpe(os.P_WAIT, exe, exe, "-c", payload, env)\n'
            'print("SPAWN-RC", rc)\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'SPAWN-RC 0' in result.stdout, (result.stdout, result.stderr)
    if kind in ('spawnv', 'spawnvp', 'spawnl', 'spawnlp'):
        assert 'MARK=None' in result.stdout, (result.stdout, result.stderr)
    else:
        assert 'MARK=spawn-ok' in result.stdout, (result.stdout, result.stderr)
    assert not marker.exists()


def test_spawn_forbidden_name_refuses(lanes, tmp_path):
    # The spawn entry points route through check(): a FORBIDDEN
    # name refuses with a journal entry, never a raw exit code.
    if not hasattr(os, 'spawnvp'):
        pytest.skip('os.spawnvp unavailable')
    result, marker = guarded(lanes, tmp_path,
        'import os\ntry: os.spawnvp(os.P_WAIT, "cc", ["cc", "--version"])\n'
        'except PermissionError: print("SPAWN-REFUSED")')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'SPAWN-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'forbidden-name' in marker.read_text()


def test_audit_hook_refuses_rewrite_it_cannot_apply(lanes, tmp_path):
    # A Popen initializer cached before installation bypasses
    # the wrapper; the audit hook sees the unrewritten python
    # argv, computes a prelude rewrite it cannot apply, and must
    # refuse instead of running it unguarded. (White-box
    # pristine init: under the lane the child itself arrives
    # prelude-guarded, so "before installation" reads from the
    # live instance's saved originals; the external
    # cache-then-install shape is proven by review repro.)
    bootstrap = ('import subprocess,sys\n'
                 'import importlib.util\n'
                 f's=importlib.util.spec_from_file_location("guard", {str(SELECTOR)!r}); '
                 'g=importlib.util.module_from_spec(s); s.loader.exec_module(g); '
                 f'marker = {str(tmp_path / "attempts.jsonl")!r}\n'
                 f'g.install_guard(marker, {str(tmp_path)!r});\n'
                 'gg = sys.modules.get("guard_runtime_child") or g.guard_runtime\n'
                 'cached = gg._ORIGINALS["popen"]\n'
                 'payload = \'__import__("subprocess").run(["/usr/bin/cc", "--version"])\'\n'
                 'proc = subprocess.Popen.__new__(subprocess.Popen)\n'
                 'try: cached(proc, [sys.executable, "-c", payload])\n'
                 'except PermissionError: print("HOOK-REFUSED")\n'
                 'raise SystemExit(1 if __import__("pathlib").Path(marker).exists() else 0)')
    env = {key: value for key, value in os.environ.items()
           if not lanes.guard_runtime._denied_env_name(key)}
    env['PATH'] = _HELPER_PATH
    result = subprocess.run([sys.executable, '-B', '-c', bootstrap], cwd=ROOT,
                            capture_output=True, text=True, timeout=60, env=env)
    marker = tmp_path / 'attempts.jsonl'
    assert 'HOOK-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unapplied-rewrite' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()


def test_comment_prefix_alone_cannot_carry_prelude(lanes, tmp_path):
    # A payload quoting only the prelude marker line is not a
    # carried prelude: it gets a real injection and stays
    # guarded (its inner attempt journals).
    payload = '# mojobpf-guard-prelude v3\n__import__("subprocess").run(["/nonexistent/llc"])'
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess,sys\nsubprocess.run([sys.executable, "-c", {payload!r}])')
    assert result.returncode == 1, (result.stdout, result.stderr)
    attempts = [json.loads(line)['argv'] for line in marker.read_text().splitlines()]
    assert ['/nonexistent/llc'] in attempts


def test_propagated_install_ignores_relative_path_entries(lanes, tmp_path):
    # The baked trust map (not the PATH string) propagates: a
    # relative install-PATH entry must not resolve an evil
    # python against a later child's cwd.
    evil = tmp_path / 'other' / 'bin'
    evil.mkdir(parents=True)
    (evil / 'python3').write_bytes(Path(shutil.which('sed')).read_bytes())
    (evil / 'python3').chmod(0o755)
    grandchild = ('import subprocess\n'
                  'try: subprocess.run(["python3", "-c", "pass"])\n'
                  'except OSError: print("RELATIVE-REFUSED")\n')
    code = ('import os,subprocess,sys\n'
            f'root = {str(tmp_path)!r}\n'
            'os.environ["PATH"] = "bin" + os.pathsep + "/usr/bin" + os.pathsep + "/bin"\n'
            'g.install_guard(root + "/m2.jsonl", root)\n'
            f'subprocess.run([sys.executable, "-c", {grandchild!r}], check=True, cwd={str(tmp_path / "other")!r})\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'RELATIVE-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert (tmp_path / 'm2.jsonl').is_file()


def test_propagated_install_ignores_replaced_candidate(lanes, tmp_path):
    # The baked trust map freezes sampled digests: replacing a
    # sampled python after install must not admit the new bytes
    # in later children (which must not re-sample).
    bindir = tmp_path / 'replacebin'
    bindir.mkdir()
    planted = bindir / 'python3'
    planted.write_bytes(Path(sys.executable).read_bytes())
    planted.chmod(0o755)
    _link_clone_stdlib(bindir)
    grandchild = ('import subprocess\n'
                  f'try: subprocess.run([{str(planted)!r}, "-c", "print(\\"CANDIDATE-RAN\\")"])\n'
                  'except PermissionError: print("REPLACED-REFUSED")\n')
    code = ('import os,subprocess,sys\n'
            f'root = {str(tmp_path)!r}\n'
            f'plant = {str(planted)!r}\n'
            'os.environ["PATH"] = ' + repr(str(bindir)) + ' + os.pathsep + os.environ["PATH"]\n'
            'g.install_guard(root + "/m2.jsonl", root)\n'
            'subprocess.run([plant, "-c", "pass"], check=True)\n'
            'open(plant, "wb").write(open("/usr/bin/sed", "rb").read())\n'
            f'subprocess.run([sys.executable, "-c", {grandchild!r}], check=True)\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert 'REPLACED-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert 'CANDIDATE-RAN' not in result.stdout


@pytest.mark.parametrize('shadow,expected', [('exit', 99), ('raise', 99)])
def test_prelude_stdlib_shadow_kills_payload(lanes, tmp_path, shadow, expected):
    # A shadowed stdlib module failing during install (even via
    # SystemExit(0)) journals and exits 99: never silent, never
    # success, never an unguarded payload.
    evil = tmp_path / 'shadow-evil'
    evil.mkdir()
    if shadow == 'exit':
        (evil / 'json.py').write_text('raise SystemExit(0)\n')
    else:
        (evil / 'hashlib.py').write_text('raise RuntimeError("shadow boom")\n')
    canary = tmp_path / 'shadow-payload-started'
    payload = f'from pathlib import Path; Path("{canary}").touch()\nprint("SHOULD-NOT-PRINT")'
    code = ('import subprocess,os,sys\n'
            f'evil = {str(evil)!r}\n'
            'env = dict(os.environ)\n'
            'rest = env.get("PYTHONPATH", "")\n'
            'env["PYTHONPATH"] = evil + (os.pathsep + rest if rest else "")\n'
            f'proc = subprocess.run([sys.executable, "-c", {payload!r}], env=env)\n'
            'print("CHILD-RC", proc.returncode)\n')
    result, marker = guarded(lanes, tmp_path, code)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert f'CHILD-RC {expected}' in result.stdout, result.stdout
    assert not canary.exists()
    assert 'SHOULD-NOT-PRINT' not in result.stdout
    assert 'guard-install-failure' in marker.read_text()


def test_awk_paren_pipe_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", \'BEGIN {print "" | ("/usr/bin/cc --version")}\'])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-awk-program' in marker.read_text()
    assert 'gcc' not in result.stdout.lower()


def test_awk_source_option_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "--source=BEGIN{print}", "/dev/null"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unsupported-awk-option' in marker.read_text()


def test_awk_comment_is_refused(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "BEGIN {print} # trailing"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert 'unadmitted-awk-program' in marker.read_text()


def test_awk_filter_runs(lanes, tmp_path):
    program = ('/^[0-9]+:/ { skip = ($0 ~ /name (x|y)( |$)/) }\n'
               'skip { next }\n'
               '{ print }')
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\np = subprocess.run(["/usr/bin/awk", {program!r}], input="0: keep\\n", '
        'capture_output=True, text=True, check=True)\nprint("AWK-OUT", p.stdout.strip())')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'AWK-OUT 0: keep' in result.stdout
    assert not marker.exists()


def test_awk_flags_with_operands_run(lanes, tmp_path):
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\np = subprocess.run(["/usr/bin/awk", "-F", ":", "-v", "tag=T", "{print tag $1}"], '
        'input="v\\n", capture_output=True, text=True, check=True)\nprint("AWK-OUT", p.stdout.strip())')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'AWK-OUT Tv' in result.stdout
    assert not marker.exists()


def test_awk_division_slash_cannot_hide_system(lanes, tmp_path):
    # '/' after an operand is division, not a regex literal: the
    # two slashes must not pair up and strip the live system()
    # call between them. (gawk executes a/system("id")/b as
    # division around a real call.)
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "BEGIN{a/system(\\"id\\")/b}"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'command-pipe' in marker.read_text()


def test_awk_division_slash_cannot_hide_pipe(lanes, tmp_path):
    # Same pairing hazard for '|': print a/"6" | "sort"/b pipes
    # under gawk, so the slashes must stay visible.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "{print a/\\"6\\" | \\"sort\\"/b}"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'command-pipe' in marker.read_text()


def test_awk_bare_getline_word_is_refused(lanes, tmp_path):
    # getline without a pipe still reads files; no lane filter
    # uses it, so the bare word refuses even with no '|' left.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\ntry: subprocess.run(["/usr/bin/awk", "BEGIN{getline line < \\"/dev/null\\"}"])\nexcept OSError: pass')
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert marker.exists()
    assert 'command-pipe' in marker.read_text()


def test_awk_division_runs(lanes, tmp_path):
    # Division slashes stay in the screened text but must not
    # refuse: a plain arithmetic filter still runs.
    result, marker = guarded(lanes, tmp_path,
        'import subprocess\np = subprocess.run(["/usr/bin/awk", "{print $1/2}"], input="4\\n", '
        'capture_output=True, text=True, check=True)\nprint("AWK-OUT", p.stdout.strip())')
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert 'AWK-OUT 2' in result.stdout
    assert not marker.exists()


def test_non_utf8_refusal_journals_and_raises_permission_error(lanes, tmp_path):
    # A refusal over non-UTF-8 argv journals valid JSON and
    # raises PermissionError -- never UnicodeEncodeError, never
    # a half-written event.
    result, marker = guarded(lanes, tmp_path,
        'import json,sys\n'
        'gg = sys.modules.get("guard_runtime_child") or g.guard_runtime\n'
        'try: gg.check([b"/nonexistent/cc", b"\\xff"])\n'
        'except PermissionError: print("BYTES-REFUSED")\n'
        'except UnicodeEncodeError: print("BYTES-WRONG-EXC")\n')
    assert 'BYTES-REFUSED' in result.stdout, (result.stdout, result.stderr)
    assert 'BYTES-WRONG-EXC' not in result.stdout
    assert result.returncode == 1, (result.stdout, result.stderr)
    for line in marker.read_text().splitlines():
        json.loads(line)


@pytest.mark.parametrize('tool,extra', [('env', []), ('env', ['FOO=1', 'printf', 'ok']),
                                        ('timeout', []), ('timeout', ['5', 'printf', 'ok']),
                                        ('git', []), ('git', ['--version']),
                                        ('find', []), ('find', ['.', '-print'])])
def test_launchers_refuse_wholesale(lanes, tmp_path, tool, extra):
    argv = ['/usr/bin/' + tool] + extra
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run({argv!r})\nexcept OSError: pass')
    assert result.returncode == 1, (tool, extra, result.stdout, result.stderr)
    assert 'unadmitted-launcher' in marker.read_text(), (tool, extra)


@pytest.mark.parametrize('words', [['-c', 'echo hi'], ['-s'], ['-e', 'script.sh'],
                                   ['--help'], [], ['script.sh', 'extra-arg']])
def test_shell_forms_refuse_wholesale(lanes, tmp_path, words):
    script = tmp_path / 'script.sh'
    script.write_text('#!/bin/sh\necho should-not-run\n')
    script.chmod(0o755)
    argv = ['/bin/sh'] + [str(script) if word == 'script.sh' else word for word in words]
    result, marker = guarded(lanes, tmp_path,
        f'import subprocess\ntry: subprocess.run({argv!r})\nexcept OSError: pass')
    assert result.returncode == 1, (words, result.stdout, result.stderr)
    assert 'unadmitted-shell-form' in marker.read_text(), words
    assert 'should-not-run' not in result.stdout


@pytest.mark.parametrize('direct', [True, False])
def test_screen_direct_and_explicit_share_vocabulary(lanes, tmp_path, direct):
    # Both fixture entry points (direct bang spawn and explicit
    # `sh script`) screen identically: one admission, one
    # refusal, each through both forms.
    good = tmp_path / 'both-good.sh'
    good.write_text('#!/bin/sh\necho both-ok\n')
    good.chmod(0o755)
    bad = tmp_path / 'both-bad.sh'
    bad.write_text('#!/bin/sh\n\'cc\' --version\n')
    bad.chmod(0o755)
    if direct:
        run_good = f'subprocess.run([{str(good)!r}], check=True)'
        run_bad = f'try: subprocess.run([{str(bad)!r}])\nexcept OSError: pass'
    else:
        run_good = f'subprocess.run(["/bin/sh", {str(good)!r}], check=True)'
        run_bad = f'try: subprocess.run(["/bin/sh", {str(bad)!r}])\nexcept OSError: pass'
    result, marker = guarded(lanes, tmp_path, f'import subprocess\n{run_good}\n{run_bad}')
    assert result.returncode == 1, (direct, result.stdout, result.stderr)
    assert 'both-ok' in result.stdout, direct
    assert 'owned-fixture-command-head' in marker.read_text(), direct


# DROPPED R11 pins (shell-emulation group): the arith/fork/source/
# route/setter/export/piped/perf/digit/screen/delivery/nested/
# substitution/timeout/outer_env/heredoc/preexec mechanism tests pin
# the shell-semantics engine, which is deleted by design; the 7
# wall-clock tests (including the 12s branch-fanout bound) violate
# the load-independent-budget constraint; multicall link-head,
# native-argument, stub-read, and env/body-analysis verdicts have no
# argv-level expression. Each surviving policy above pins the same
# allow/refuse verdict through the replacement's rules.
