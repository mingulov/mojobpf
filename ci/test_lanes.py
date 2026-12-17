# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Lane ownership validation and tool-allowlist lane runner.

Every test module belongs to exactly one lane (OWNERS). The runner
collects and runs one lane per process, refuses skipped or
deselected tests, and requires the observed nodes to equal the
expected nodes exactly. On guarded lanes the tool allowlist
additionally refuses forbidden or unadmitted tool executions.
"""
import argparse
import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import guard_runtime
except ImportError:
    guard_runtime = None

OWNERS = {
    'unit': (
        'tests/harness/test_process_guardian_checks.py',
        'tests/harness/test_tool_admission.py',
        'tests/unit/test_artifact_publication.py',
        'tests/unit/test_check_build_agreement.py',
        'tests/unit/test_ci_workflow_contract.py',
        'tests/unit/test_cleanup_guest_filter.py',
        'tests/unit/test_coverage_ledger.py',
        'tests/unit/test_event_decoder.py',
        'tests/unit/test_exec_chain.py',
        'tests/unit/test_guest_packet_runs.py',
        'tests/unit/test_helpers.py',
        'tests/unit/test_hostile_inputs.py',
        'tests/unit/test_inspect_btf.py',
        'tests/unit/test_lane_lock.py',
        'tests/unit/test_leakage_guard.py',
        'tests/unit/test_manifest.py',
        'tests/unit/test_matrix_runner.py',
        'tests/unit/test_mirror_sync.py',
        'tests/unit/test_release_attestation.py',
        'tests/unit/test_release_qualification.py',
        'tests/unit/test_process_guardian.py',
        'tests/unit/test_safeio.py',
        'tests/unit/test_schema_conformance.py',
        'tests/unit/test_sdk_surface.py',
        'tests/unit/test_sealed_fs.py',
        'tests/unit/test_stray_map_filter.py',
        'tests/unit/test_suite_pin_ownership.py',
        'tests/unit/test_target_bootstrap.py',
        'tests/unit/test_target_controller.py',
        'tests/unit/test_validation_contracts.py',
    ),
    'package': (
        'tests/packaging/test_sdist_distribution.py',
        'tests/packaging/test_wheel_contents.py',
    ),
    'compiler': (
        'compiler/tests/test_calls_abi.py',
        'compiler/tests/test_exit_return.py',
        'compiler/tests/test_ir_roundtrip.py',
        'compiler/tests/test_isa_alu32.py',
        'compiler/tests/test_isa_alu64.py',
        'compiler/tests/test_isa_atomic.py',
        'compiler/tests/test_isa_cpu.py',
        'compiler/tests/test_isa_cpu_refused.py',
        'compiler/tests/test_isa_endian.py',
        'compiler/tests/test_isa_legacy.py',
        'compiler/tests/test_isa_jcc.py',
        'compiler/tests/test_isa_jmp.py',
        'compiler/tests/test_isa_logic64.py',
        'compiler/tests/test_isa_mem.py',
        'compiler/tests/test_isa_pseudo.py',
        'compiler/tests/test_isa_regs.py',
        'compiler/tests/test_parsed_audit.py',
        'compiler/tests/test_parsed_elf.py',
        'compiler/tests/test_parsed_lowering.py',
        'compiler/tests/test_pseudo_func.py',
        'compiler/tests/test_static_call.py',
        'compiler/tests/test_target_model.py',
        'compiler/tests/test_target_proof_table.py',
        'tests/codegen_cost/test_collect.py',
        'tests/compile/subset/test_subset_audit.py',
        'tests/compile/test_adapter_verify.py',
        'tests/compile/test_build_pipeline.py',
        'tests/compile/test_diagnostic_catalog.py',
        'tests/compile/test_example_cli_builds.py',
        'tests/compile/test_frontend_dialect.py',
        'tests/compile/test_probe_export.py',
        'tests/compile/test_route_dispatch.py',
        'tests/compile/test_subset_rejection.py',
        'tests/core/test_core_audit.py',
        'tests/core/test_core_build.py',
        'tests/core/test_core_object.py',
        'tests/differential/test_packets.py',
        'tests/differential/test_scalars.py',
        'tests/elf/test_artifact_contract.py',
        'tests/elf/test_btf_flags.py',
        'tests/elf/test_combined_struct.py',
        'tests/elf/test_elf_sections.py',
        'tests/elf/test_enum_btf.py',
        'tests/elf/test_event_struct.py',
        'tests/elf/test_float_btf.py',
        'tests/elf/test_func_btf.py',
        'tests/elf/test_fwd_btf.py',
        'tests/elf/test_generalized_maps.py',
        'tests/elf/test_layouts.py',
        'tests/elf/test_map_btf.py',
        'tests/elf/test_map_contract.py',
        'tests/elf/test_minimal_object.py',
        'tests/elf/test_modifier_btf.py',
        'tests/elf/test_mutations.py',
        'tests/elf/test_net_struct.py',
        'tests/elf/test_packet_struct.py',
        'tests/elf/test_parse_struct.py',
        'tests/elf/test_reserve_struct.py',
        'tests/elf/test_subprog_struct.py',
        'tests/elf/test_tracepoint_struct.py',
        'tests/elf/test_uprobe_struct.py',
        'tests/ir/test_adapter_validation.py',
        'tests/ir/test_audit.py',
        'tests/ir/test_helper_lowering.py',
        'tests/ir/test_optimization_invariants.py',
        'tests/ir/test_probe_abi.py',
        'tests/packaging/test_adapter_generation.py',
        'tests/packaging/test_installed_build.py',
        'tests/packaging/test_installed_diagnostics.py',
        'tests/packaging/test_sdk_compat.py',
        'tests/kernel/test_btf_dualshape_bounds.py',
        'tests/unit/test_build_commands.py',
        'tests/unit/test_capability_inventory.py',
        'tests/unit/test_frontend_cfg_oracle.py',
        'tests/unit/test_guest_proc.py',
        'tests/unit/test_hosted_provision.py',
        'tests/unit/test_lock_refresh.py',
        'tests/unit/test_native_adapter.py',
        'tests/unit/test_nm_crosscheck.py',
        'tests/unit/test_portability_locks.py',
        'tests/unit/test_prog_flags.py',
        'tests/unit/test_qualification_producer.py',
        'tests/unit/test_subset_kernel_build.py',
        'tests/unit/test_toolchain.py',
        'tests/unit/test_verify.py',
        'tests/verifier/test_subset_doc.py',
    ),
    'smoke': (
        'tests/smoke/test_xdp_counter_smoke.py',
    ),
    'guest': (
        'tests/kernel/test_arch_portability.py',
        'tests/kernel/test_array_maps.py',
        'tests/kernel/test_atomic_qual.py',
        'tests/kernel/test_cleanup.py',
        'tests/kernel/test_endian_qual.py',
        'tests/kernel/test_legacy_qual.py',
        'tests/kernel/test_core_layouts.py',
        'tests/kernel/test_generalized_arrays.py',
        'tests/kernel/test_hash_maps.py',
        'tests/kernel/test_alu32_qual.py',
        'tests/kernel/test_alu64_qual.py',
        'tests/kernel/test_isa_cpu_qual.py',
        'tests/kernel/test_logic64_qual.py',
        'tests/kernel/test_mem_qual.py',
        'tests/kernel/test_pseudo_qual.py',
        'tests/kernel/test_jcc_qual.py',
        'tests/kernel/test_jmp_qual.py',
        'tests/kernel/test_regs_qual.py',
        'tests/kernel/test_joint_stack.py',
        'tests/kernel/test_lru_maps.py',
        'tests/kernel/test_percpu_hash_maps.py',
        'tests/kernel/test_map_roundtrip.py',
        'tests/kernel/test_mojo_percpu.py',
        'tests/kernel/test_mojo_xdp.py',
        'tests/kernel/test_net_classifier.py',
        'tests/kernel/test_packet_sdk.py',
        'tests/kernel/test_parse_checksum_sdk.py',
        'tests/kernel/test_percpu_maps.py',
        'tests/kernel/test_ringbuf_reserve.py',
        'tests/kernel/test_subprog_calls.py',
        'tests/kernel/test_tracepoint_counter.py',
        'tests/kernel/test_tracepoint_events.py',
        'tests/kernel/test_tracing_lifecycle.py',
        'tests/kernel/test_uprobe_register.py',
        'tests/kernel/test_xdp_accounting.py',
        'tests/packaging/test_external_consumer.py',
        'tests/packaging/test_hash_consumer.py',
        'tests/packaging/test_reserve_consumer.py',
        'tests/packaging/test_subprog_consumer.py',
        'tests/packaging/test_uprobe_consumer.py',
        'tests/verifier/test_helper_licenses.py',
        'tests/verifier/test_subset_kernel.py',
    ),
}

# Lanes whose tool executions the guard supervises. The package and
# compiler lanes build with the toolchain (admitted by
# toolchains.lock.json, not the exec guard) and the guest lane runs
# under the tool-admission lease system, so those lanes validate
# ownership only.
GUARDED_LANES = ('unit',)

# Unit-owned modules the smoke lane re-runs for its bounded
# subset (SDK surface, safeio, helpers). They stay owned by the
# unit lane (ownership is single-homed; reuse is not ownership),
# and they run identically guarded or not: they spawn no tools
# and reference no guard state. The smoke lane itself stays
# ownership-only like the compiler lane, because its own module
# builds with the real toolchain.

# Canonical tester environment (see docs/install.md "Run the
# test lanes" and ci/canonical-test-requirements.txt): the
# exact interpreter plus the load-bearing package pins. A
# portability test pins these identical to the workflow, the
# requirements file, and the install recipe; re-pin all four
# together.
CANONICAL_PYTHON = (3, 11, 17)
CANONICAL_PACKAGES = (
    ("pytest", "9.0.2"),
    ("setuptools", "84.2.1"),
    ("jsonschema", "4.23.0"),
)

SMOKE_REUSE = (
    'tests/unit/test_sdk_surface.py',
    'tests/unit/test_safeio.py',
    'tests/unit/test_helpers.py',
)


def lane_modules(lane):
    """Return the modules one ``--lane`` run executes, in order."""
    if lane == 'smoke':
        # Cheapest first: the reused unit modules, then the one
        # real build plus inspect.
        return list(SMOKE_REUSE) + list(OWNERS[lane])
    return list(OWNERS[lane])


def canonical_drift():
    """Return canonical-environment mismatches, or an empty list.

    Compares the running interpreter and the load-bearing
    installed packages against ``CANONICAL_PYTHON`` and
    ``CANONICAL_PACKAGES``. Each entry names what drifted and
    the expected value; an empty list means canonical.
    """
    drift = []
    observed = tuple(sys.version_info[:3])
    if observed != tuple(CANONICAL_PYTHON):
        drift.append(
            "python %s (want %s)"
            % (
                ".".join(str(part) for part in observed),
                ".".join(str(part) for part in CANONICAL_PYTHON),
            )
        )
    try:
        from importlib.metadata import version
    except ImportError:
        drift.append("importlib.metadata unavailable")
        return drift
    for name, want in CANONICAL_PACKAGES:
        try:
            got = version(name)
        except Exception:
            drift.append("%s missing (want %s)" % (name, want))
            continue
        if got != want:
            drift.append("%s %s (want %s)" % (name, got, want))
    return drift

HOST_TOOLS = guard_runtime.HOST_TOOLS if guard_runtime else ()
FORBIDDEN = guard_runtime.FORBIDDEN if guard_runtime else None


def install_guard(marker, fixture_root):
    if guard_runtime is None:
        raise RuntimeError('guard runtime unavailable; refusing unguarded lane')
    # A prelude-started process already runs the guard from the
    # published copy: reinstall through that same module
    # instance, or the hooks double-wrap with split-brain
    # globals (the wrapper admits by one trust set while the
    # inner hook refuses by another).
    existing = sys.modules.get('guard_runtime_child')
    if existing is not None:
        existing.install_guard(str(marker), str(fixture_root))
        return
    guard_runtime.install_guard(str(marker), str(fixture_root))


def active():
    existing = sys.modules.get('guard_runtime_child')
    if existing is not None:
        return existing.active()
    return bool(guard_runtime) and guard_runtime.active()


def validate_ownership(files, nodes, owners):
    """Map every file and node to its lane; refuse drift either way."""
    by_file = {}
    for lane, modules in owners.items():
        for module in modules:
            if module in by_file:
                raise ValueError('duplicate file ownership: %s' % module)
            by_file[module] = lane
    for found in files:
        if found not in by_file:
            raise ValueError('unowned test file: %s' % found)
    for owned in by_file:
        if owned not in set(files):
            raise ValueError('owned test file absent: %s' % owned)
    by_node = {}
    for node in nodes:
        if node in by_node:
            raise ValueError('duplicate collected node: %s' % node)
        filepart = node.split('::', 1)[0]
        if filepart not in by_file:
            raise ValueError('unowned collected node: %s' % node)
        by_node[node] = by_file[filepart]
    return by_file, by_node


def required_result(results, lanes):
    """Gate exit: 0 only when every named lane reports success."""
    for lane in lanes:
        if results.get(lane) != 'success':
            return 2
    return 0


# Static names approved for reporting from this synthetic process-lifecycle
# module only. All other cases are addressable by a hash of their collected
# ordinal, which never incorporates arbitrary test text or parameter values.
_LIFECYCLE_MODULE = "tests/unit/test_guest_proc.py"
_LIFECYCLE_EVENT_LIMIT = 4
_LIFECYCLE_FUNCTIONS = frozenset({
    "test_owned_success_passthrough",
    "test_owned_timeout_kills_tree_and_saves_partial_once",
    "test_owned_interrupt_during_timeout_drain_still_saves_log",
    "test_owned_interrupt_reaps_tree_and_propagates",
    "test_kill_guest_tree_reports_clean_when_reaped",
    "test_kill_guest_tree_reports_deadline_survivors",
    "test_census_detects_owned_stray_and_reap_cleans",
    "test_census_detects_reparented_group_member",
    "test_reap_zombie_children",
})


def _public_lifecycle_failures(state):
    """Report only validated phase/ordinal and optional fixed function labels."""
    rows = state.get('lifecycle_failure_slots')
    nodes = state.get('nodes')
    if not isinstance(rows, list) or not isinstance(nodes, list):
        return []
    events = []
    seen = set()
    for row in rows[:8]:
        if not isinstance(row, list) or len(row) != 2:
            continue
        slot, phase = row
        if type(slot) is not int or not (0 <= slot < len(nodes)):
            continue
        if phase not in ('setup', 'call', 'teardown') or (slot, phase) in seen:
            continue
        node = nodes[slot]
        if not isinstance(node, str):
            continue
        module, sep, suffix = node.partition("::")
        if module != _LIFECYCLE_MODULE or not sep:
            continue
        case = hashlib.sha256(f"guest-lifecycle-v1:{slot}".encode("ascii")).hexdigest()[:16]
        event = {'case': case, 'phase': phase}
        name = suffix.partition("[")[0]
        if name in _LIFECYCLE_FUNCTIONS:
            event['function'] = name
        events.append(event)
        seen.add((slot, phase))
        if len(events) == _LIFECYCLE_EVENT_LIMIT:
            break
    return events


_PLUGIN_SOURCE = '''
import json
import os

STATE = {"nodes": [], "skipped": [], "deselected": [], "passed": 0,
         "failed": 0, "setup_errors": 0, "teardown_errors": 0}
LIFECYCLE = os.environ.get("LANES_LIFECYCLE_REPORT") == "1"
if LIFECYCLE:
    STATE["lifecycle_failure_slots"] = []


def pytest_collection_finish(session):
    STATE["nodes"] = [item.nodeid for item in session.items]


def pytest_collectreport(report):
    if report.skipped:
        STATE["skipped"].append(report.nodeid)


def pytest_deselected(items):
    STATE["deselected"].extend(item.nodeid for item in items)


def pytest_runtest_logreport(report):
    if (LIFECYCLE and report.failed and report.when in ("setup", "call", "teardown")
            and len(STATE["lifecycle_failure_slots"]) < 8):
        try:
            slot = STATE["nodes"].index(report.nodeid)
        except ValueError:
            pass
        else:
            STATE["lifecycle_failure_slots"].append([slot, report.when])
    if report.failed and report.when in ("setup", "teardown"):
        STATE[report.when + "_errors"] += 1
    if report.when != "call" and not report.skipped:
        return
    if report.skipped:
        STATE["skipped"].append(report.nodeid)
    elif report.passed:
        STATE["passed"] += 1
    elif report.failed:
        STATE["failed"] += 1


def pytest_sessionfinish(session, exitstatus):
    STATE["exit"] = exitstatus
    with open(os.environ["LANES_REPORT_PATH"], "w") as handle:
        json.dump(STATE, handle)
'''


def _run_pytest(paths, report_path, workdir, collect_only=False, *, hosted=False):
    plugin = os.path.join(workdir, 'lanes_pytest_plugin.py')
    if not os.path.exists(plugin):
        with open(plugin, 'w', encoding='utf-8') as handle:
            handle.write(_PLUGIN_SOURCE)
    argv = [
        sys.executable, '-B', '-m', 'pytest', '-q', '--assert=plain',
        '-p', 'no:cacheprovider', '-p', 'lanes_pytest_plugin',
        '--rootdir', str(ROOT),
        '--import-mode=importlib', '-o', 'addopts=',
    ]
    if collect_only:
        argv.append('--collect-only')
    argv.extend(paths if isinstance(paths, list) else [paths])
    env = dict(os.environ)
    env['LANES_REPORT_PATH'] = str(report_path)
    env.pop('LANES_LIFECYCLE_REPORT', None)
    if hosted and not collect_only and paths == [_LIFECYCLE_MODULE]:
        env['LANES_LIFECYCLE_REPORT'] = '1'
    # This selector is private to the hosted compiler workers. Never
    # inherit it from the shell or expose it to a later ordinary lane.
    env.pop('MOJOBPF_CI_PRODUCER', None)
    if hosted:
        env['MOJOBPF_CI_PRODUCER'] = 'linux-x64-v1'
    # The runner owns pytest's flags completely: inherited
    # addopts could collect without executing (or deselect),
    # and autoloaded entry-point plugins are outside the
    # reviewed lane. Scrub both; the argv above is explicit.
    env.pop('PYTEST_ADDOPTS', None)
    env.pop('PYTEST_PLUGINS', None)
    env['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'
    # Inherited optimization would strip every assert while the
    # lane still reports passes (pytest runs --assert=plain, so
    # nothing re-enables them): a green lane would prove
    # nothing. Lane verdicts always run with asserts active.
    env.pop('PYTHONOPTIMIZE', None)
    # Sibling imports between test modules (from test_x import ...)
    # resolve through sys.path even under --import-mode=importlib.
    # Every imported sibling name is unique across the tree, so
    # exposing all owned directories cannot mis-resolve. src/ is
    # exposed for the same reason the unit conftest adds it: every
    # worker must import mojobpf without depending on which
    # subtree's conftest loads.
    sibling_dirs = sorted(
        {str(ROOT / os.path.dirname(m)) for mods in OWNERS.values() for m in mods}
    )
    env['PYTHONPATH'] = os.pathsep.join(
        [workdir, str(ROOT / 'src')] + sibling_dirs + [env.get('PYTHONPATH', '')]
    )
    proc = subprocess.run(
        argv, cwd=str(ROOT), env=env, capture_output=True, text=True,
    )
    with open(report_path, encoding='utf-8') as handle:
        state = json.load(handle)
    state['proc_returncode'] = proc.returncode
    state['proc_stdout'] = proc.stdout
    state['proc_stderr'] = proc.stderr
    return state


def collect(paths):
    """Collect node IDs for paths; skipped or deselected nodes fail."""
    if isinstance(paths, str):
        paths = [paths]
    workdir = tempfile.mkdtemp(prefix='lanes-collect-')
    try:
        report = os.path.join(workdir, 'collect.json')
        state = _run_pytest(paths, report, workdir, collect_only=True)
        if state['skipped'] or state['deselected']:
            raise ValueError(
                'collection skipped or deselected: %r %r'
                % (state['skipped'], state['deselected'])
            )
        if state['proc_returncode'] != 0:
            raise ValueError(
                'collection failed: %s%s'
                % (state['proc_stdout'][-2000:], state['proc_stderr'][-2000:])
            )
        return state['nodes']
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def run_tests(paths, report, *, hosted=False):
    """Run paths in a fresh process; write the per-module report."""
    if isinstance(paths, str):
        paths = [paths]
    workdir = os.path.dirname(os.path.abspath(report))
    state = _run_pytest(paths, report, workdir, hosted=hosted)
    outcome = {
        'nodes': state['nodes'],
        'passed': state['passed'],
        'failed': state['failed'],
        'exit': 0,
    }
    if state['skipped'] or state['deselected'] or not state['nodes']:
        outcome['exit'] = 2
    elif state['passed'] + state['failed'] != len(state['nodes']):
        # Every collected node must show a call report: a
        # collection-only run (passed=failed=0) is not a pass.
        outcome['exit'] = 2
    elif state['failed'] or state['proc_returncode'] != 0:
        outcome['exit'] = 1
    if outcome['exit']:
        # A nonzero worker exit may be a fixture error, even with no
        # failed calls. Keep CI actionable without echoing arbitrary
        # worker output or parameterized test IDs into public logs.
        outcome['diagnostics'] = {
            'selected': len(state['nodes']),
            'passed': state['passed'],
            'failed': state['failed'],
            'skipped': len(state['skipped']),
            'deselected': len(state['deselected']),
            'setup_errors': state['setup_errors'],
            'teardown_errors': state['teardown_errors'],
            'pytest_exit': state['proc_returncode'],
        }
        if hosted and paths == [_LIFECYCLE_MODULE]:
            events = _public_lifecycle_failures(state)
            if events:
                outcome['diagnostics']['lifecycle_failures'] = events
    with open(report, 'w', encoding='utf-8') as handle:
        json.dump(outcome, handle)
    return outcome


def run_lane(lane, work, *, hosted=False):
    """Run one lane module-per-process; return the process exit code."""
    if hosted and (lane != 'compiler' or 'MOJOBPF_TEST_EVIDENCE' in os.environ):
        raise ValueError('hosted producer is only for non-release compiler validation')
    modules = lane_modules(lane)
    expected_path = os.path.join(work, 'expected.json')
    expected_nodes = collect(modules)
    with open(expected_path, 'w', encoding='utf-8') as handle:
        json.dump({'nodes': expected_nodes}, handle)
    observed = []
    module_results = {}
    failed_modules = {}
    for index, module in enumerate(modules):
        report = os.path.join(work, 'module-%d.json' % index)
        outcome = run_tests([module], report, hosted=hosted)
        observed.extend(outcome['nodes'])
        if outcome['exit']:
            failed_modules[module] = outcome['diagnostics']
        module_results[module] = 'success' if outcome['exit'] == 0 else 'failure'
    validate_ownership(modules, observed, {lane: tuple(modules)})
    if sorted(observed) != sorted(expected_nodes) or len(observed) != len(expected_nodes):
        print('observed nodes differ from collected nodes', file=sys.stderr)
        return 2
    summary = {
        'lane': lane,
        'modules': len(modules),
        'selected_nodes': len(expected_nodes),
        'observed_nodes': len(observed),
        'passed': sum(1 for value in module_results.values() if value == 'success'),
        'exit': required_result(module_results, tuple(modules)),
    }
    if hosted:
        summary.update(lane='compiler-hosted', release_qualified=False)
    if failed_modules:
        summary['failed_modules'] = failed_modules
    print(json.dumps(summary))
    return summary['exit']


def matrix_suites():
    """Read the VM matrix suites via AST (never import the runner)."""
    source = Path(ROOT) / 'ci' / 'run_vm_tests.py'
    tree = ast.parse(source.read_text(encoding='utf-8'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') == 'SUITES':
            return ast.literal_eval(node.value)
    raise ValueError('SUITES not found in ci/run_vm_tests.py')


def inventory():
    """Closed-world report: files, nodes, matrix suites, direct mapping."""
    # The runner owns the mapping; it is not itself a mapped module.
    # Alongside .pixi and the canonical .venv, the installation
    # guide builds wheels in a venv under build/. Ignore tests
    # vendored by that environment (including pip's), not every
    # directory named build or even other files in root build/.
    build_envs = {
        config.parent for config in (ROOT / 'build').rglob('pyvenv.cfg')
        if config.is_file()
    }
    files = sorted(
        str(path.relative_to(ROOT))
        for path in Path(ROOT).rglob('test_*.py')
        if '__pycache__' not in path.parts and '.pixi' not in path.parts
        and '.venv' not in path.parts
        and not build_envs.intersection(path.parents)
        and path.relative_to(ROOT) != Path('ci/test_lanes.py')
    )
    owned = [module for modules in OWNERS.values() for module in modules]
    nodes = collect(owned)
    by_file, by_node = validate_ownership(files, nodes, OWNERS)
    suites = matrix_suites()
    direct = {}
    for name, path, _timeout in suites:
        if by_file.get(path) != 'guest':
            raise ValueError('matrix suite not guest-owned: %s' % path)
        direct[path] = 'matrix:%s' % name
    return {
        'files': by_file,
        'nodes': by_node,
        'direct': direct,
        'matrix_suites': [list(entry) for entry in suites],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog='test_lanes.py')
    parser.add_argument('--lane', default='unit')
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--collect-only', action='store_true')
    parser.add_argument('--guard-tools', action='store_true')
    parser.add_argument('--canonical', action='store_true')
    parser.add_argument('--hosted-compiler', action='store_true',
                        help='validate the pinned hosted producer, never a release receipt')
    args = parser.parse_args(argv)
    if 'MOJOBPF_CI_PRODUCER' in os.environ:
        print('producer selection is internal to the lane runner', file=sys.stderr)
        return 2
    if args.hosted_compiler and (
        args.lane != 'compiler' or args.canonical or args.check or args.collect_only
        or 'MOJOBPF_TEST_EVIDENCE' in os.environ
    ):
        print('hosted producer requires a separate compiler validation run', file=sys.stderr)
        return 2
    if args.lane not in OWNERS:
        print('unknown lane: %s' % args.lane, file=sys.stderr)
        return 2
    if args.canonical or args.hosted_compiler:
        drift = canonical_drift()
        if drift:
            print(
                'not the canonical test environment (%s); provision '
                '.venv per docs/install.md "Run the test lanes"'
                % ("; ".join(drift),),
                file=sys.stderr,
            )
            return 2
    try:
        if args.check:
            print(json.dumps(inventory()))
            return 0
        if args.collect_only:
            print(json.dumps(collect(lane_modules(args.lane))))
            return 0
        work = tempfile.mkdtemp(prefix='lane-%s-' % args.lane)
        marker = os.path.join(work, 'attempts.jsonl')
        if args.guard_tools:
            if args.lane in GUARDED_LANES:
                install_guard(marker, str(ROOT))
            else:
                print(
                    'lane %s runs ownership-only under --guard-tools '
                    '(toolchain admitted by toolchains.lock.json; guest '
                    'tools by the tool-admission lease system)' % args.lane
                )
        outcome = run_lane(args.lane, work, hosted=args.hosted_compiler)
        if os.path.exists(marker):
            print('forbidden tool attempt(s) recorded', file=sys.stderr)
            return 1
        return outcome
    except (ValueError, OSError, RuntimeError) as exc:
        print('%s' % exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
