# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Lane ownership validation and tool-allowlist lane runner.

Every test module belongs to exactly one lane (OWNERS). The runner
collects one lane, or one shard of it, and runs each module in its
own process, several at a time. It refuses skipped or deselected
tests, requires the observed nodes to equal the expected nodes
exactly, and names every test that failed. On guarded lanes the
tool allowlist additionally refuses forbidden or unadmitted tool
executions.
"""
import argparse
import ast
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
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
        'tests/unit/test_control_flow.py',
        'tests/unit/test_corpus_compare.py',
        'tests/unit/test_event_decoder.py',
        'tests/unit/test_exec_chain.py',
        'tests/unit/test_guard_screens.py',
        'tests/unit/test_guard_spawns.py',
        'tests/unit/test_helpers.py',
        'tests/unit/test_hostile_inputs.py',
        'tests/unit/test_inspect_btf.py',
        'tests/unit/test_lane_lock.py',
        'tests/unit/test_leakage_guard.py',
        'tests/unit/test_manifest.py',
        'tests/unit/test_matrix_runner.py',
        'tests/unit/test_mirror_sync.py',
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
        # Runs git, which the guard on the unit lane refuses.
        'tests/unit/test_release.py',
    ),
    'compiler': (
        'compiler/tests/test_calls_abi.py',
        'compiler/tests/test_exit_return.py',
        'compiler/tests/test_general_lowering.py',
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
        'tests/compile/test_general_programs.py',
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
        'tests/unit/test_frontend_cfg_oracle.py',
        'tests/unit/test_guest_proc.py',
        'tests/unit/test_hosted_provision.py',
        'tests/unit/test_lock_refresh.py',
        'tests/unit/test_native_adapter.py',
        'tests/unit/test_nm_crosscheck.py',
        'tests/unit/test_portability_locks.py',
        'tests/unit/test_prog_flags.py',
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
        'tests/kernel/test_corpus.py',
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


# Modules that run `pip wheel` in the checkout itself: they write
# and clean the repository's own build/ directory and
# src/mojobpf.egg-info. Each runs with no other module beside it.
SERIAL_MODULES = (
    'tests/packaging/test_external_consumer.py',
    'tests/packaging/test_hash_consumer.py',
    'tests/packaging/test_installed_build.py',
    'tests/packaging/test_installed_diagnostics.py',
    'tests/packaging/test_reserve_consumer.py',
    'tests/packaging/test_subprog_consumer.py',
    'tests/packaging/test_uprobe_consumer.py',
)

# Approximate seconds on a hosted runner with four jobs, for modules
# over about 20 s; any other module counts as DEFAULT_SECONDS. These
# balance shards and start long modules first. They never decide
# whether a module runs.
MODULE_SECONDS = {
    'compiler/tests/test_calls_abi.py': 21,
    'compiler/tests/test_exit_return.py': 21,
    'compiler/tests/test_parsed_elf.py': 232,
    'compiler/tests/test_parsed_lowering.py': 431,
    'compiler/tests/test_target_model.py': 29,
    'tests/codegen_cost/test_collect.py': 47,
    'tests/compile/subset/test_subset_audit.py': 53,
    'tests/compile/test_build_pipeline.py': 528,
    'tests/compile/test_diagnostic_catalog.py': 280,
    'tests/compile/test_example_cli_builds.py': 87,
    'tests/compile/test_subset_rejection.py': 77,
    'tests/core/test_core_build.py': 27,
    'tests/elf/test_artifact_contract.py': 30,
    'tests/elf/test_elf_sections.py': 26,
    'tests/elf/test_enum_btf.py': 27,
    'tests/elf/test_event_struct.py': 26,
    'tests/elf/test_float_btf.py': 27,
    'tests/elf/test_fwd_btf.py': 22,
    'tests/elf/test_generalized_maps.py': 179,
    'tests/elf/test_layouts.py': 53,
    'tests/elf/test_map_contract.py': 52,
    'tests/elf/test_modifier_btf.py': 27,
    'tests/elf/test_mutations.py': 26,
    'tests/elf/test_net_struct.py': 45,
    'tests/ir/test_optimization_invariants.py': 40,
    'tests/packaging/test_adapter_generation.py': 23,
    'tests/packaging/test_installed_diagnostics.py': 21,
    'tests/packaging/test_sdk_compat.py': 66,
    'tests/unit/test_build_commands.py': 121,
    'tests/unit/test_ci_workflow_contract.py': 28,
    'tests/unit/test_frontend_cfg_oracle.py': 29,
    'tests/unit/test_guard_screens.py': 32,
    'tests/unit/test_guard_spawns.py': 33,
    'tests/unit/test_guest_proc.py': 115,
    'tests/unit/test_matrix_runner.py': 28,
    'tests/unit/test_native_adapter.py': 71,
    'tests/unit/test_target_controller.py': 82,
    'tests/unit/test_verify.py': 41,
}
DEFAULT_SECONDS = 5

# Guarded workers record every refused tool execution in this file.
ATTEMPTS = 'attempts.jsonl'

# Lines of a failed module's output that reach the report and log.
TAIL_LINES = 60


def lane_modules(lane):
    """Return the modules one ``--lane`` run executes, in order."""
    if lane == 'smoke':
        # Cheapest first: the reused unit modules, then the one
        # real build plus inspect.
        return list(SMOKE_REUSE) + list(OWNERS[lane])
    return list(OWNERS[lane])


def _longest_first(modules):
    return sorted(modules, key=lambda module: -MODULE_SECONDS.get(module, DEFAULT_SECONDS))


def shard_modules(modules, index, count):
    """Return shard ``index`` of ``count`` (1-based) of ``modules``.

    Each module goes to the shard with the least work so far, so
    the shards always partition the modules, whatever the weights.
    """
    shards = [[] for _ in range(count)]
    loads = [0] * count
    for module in _longest_first(modules):
        target = loads.index(min(loads))
        shards[target].append(module)
        loads[target] += MODULE_SECONDS.get(module, DEFAULT_SECONDS)
    return shards[index - 1]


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


_PLUGIN_SOURCE = '''
import json
import os

STATE = {"nodes": [], "skipped": [], "deselected": [], "passed": 0,
         "failed": 0, "setup_errors": 0, "teardown_errors": 0,
         "failed_nodes": []}


def name_failure(report):
    if report.nodeid not in STATE["failed_nodes"]:
        STATE["failed_nodes"].append(report.nodeid)


def pytest_collection_finish(session):
    STATE["nodes"] = [item.nodeid for item in session.items]


def pytest_collectreport(report):
    if report.skipped:
        STATE["skipped"].append(report.nodeid)
    if not report.passed:
        name_failure(report)


def pytest_deselected(items):
    STATE["deselected"].extend(item.nodeid for item in items)


def pytest_runtest_logreport(report):
    if not report.passed:
        name_failure(report)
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


def _start_pytest(paths, report_path, workdir, collect_only=False, *, hosted=False):
    """Start one pytest worker in its own session; return the process.

    Its output goes to ``<report_path>.log``: a file never blocks
    the worker, and it survives a worker that dies.
    """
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
    with open(_log_path(report_path), 'w', encoding='utf-8') as log:
        return subprocess.Popen(
            argv, cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL,
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
        )


def _log_path(report_path):
    return str(report_path) + '.log'


def _worker_state(report_path):
    """Return the worker's own report, or None when it left none."""
    try:
        with open(report_path, encoding='utf-8') as handle:
            return json.load(handle)
    except (FileNotFoundError, ValueError):
        return None


def _output_tail(report_path):
    with open(_log_path(report_path), encoding='utf-8', errors='replace') as handle:
        return '\n'.join(handle.read().splitlines()[-TAIL_LINES:])


def _descendants(roots):
    """Return ``roots`` and every live process below them."""
    children = {}
    for entry in os.listdir('/proc'):
        if not entry.isdigit():
            continue
        try:
            with open('/proc/%s/stat' % entry, encoding='utf-8', errors='replace') as handle:
                parent = int(handle.read().rpartition(')')[2].split()[1])
        except (OSError, IndexError, ValueError):
            continue
        children.setdefault(parent, []).append(int(entry))
    found = list(roots)
    for pid in found:
        found.extend(children.get(pid, ()))
    return found


def _kill_workers(procs):
    """Kill unfinished workers with everything they started.

    Tests start sessions of their own, so the tree is walked by
    parent as well as killed by group. Each worker is stopped
    first: it cannot start more while its tree is being listed.
    """
    live = [proc for proc in procs if proc.poll() is None]
    for proc in live:
        proc.send_signal(signal.SIGSTOP)
    for pid in _descendants([proc.pid for proc in live]):
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    for proc in live:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()


def collect(paths):
    """Collect node IDs for paths; skipped or deselected nodes fail."""
    if isinstance(paths, str):
        paths = [paths]
    if not paths:
        # Without paths pytest would collect the whole tree.
        raise ValueError('no modules to run in this lane or shard')
    workdir = tempfile.mkdtemp(prefix='lanes-collect-')
    try:
        report = os.path.join(workdir, 'collect.json')
        proc = _start_pytest(paths, report, workdir, collect_only=True)
        try:
            returncode = proc.wait()
        finally:
            _kill_workers([proc])
        state = _worker_state(report)
        if state and (state['skipped'] or state['deselected']):
            raise ValueError(
                'collection skipped or deselected: %r %r'
                % (state['skipped'], state['deselected'])
            )
        if state is None or returncode != 0:
            raise ValueError(
                'collection failed (exit %d):\n%s' % (returncode, _output_tail(report))
            )
        return state['nodes']
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _outcome(report, returncode, expected=None):
    """Judge one finished worker; ``expected`` are its collected nodes."""
    state = _worker_state(report)
    reported = state is not None
    if not reported:
        state = {'nodes': [], 'passed': 0, 'failed': 0, 'skipped': [], 'deselected': [],
                 'setup_errors': 0, 'teardown_errors': 0, 'failed_nodes': []}
    nodes = state['nodes']
    outcome = {
        'nodes': nodes,
        'passed': state['passed'],
        'failed': state['failed'],
        'exit': 0,
    }
    if state['skipped'] or state['deselected'] or not nodes:
        outcome['exit'] = 2
    elif expected is not None and sorted(nodes) != sorted(expected):
        outcome['exit'] = 2
    elif state['passed'] + state['failed'] != len(nodes):
        # Every collected node must show a call report: a
        # collection-only run (passed=failed=0) is not a pass.
        outcome['exit'] = 2
    elif state['failed'] or returncode != 0:
        outcome['exit'] = 1
    if outcome['exit']:
        outcome['diagnostics'] = {
            'selected': len(nodes),
            'passed': state['passed'],
            'failed': state['failed'],
            'skipped': len(state['skipped']),
            'deselected': len(state['deselected']),
            'setup_errors': state['setup_errors'],
            'teardown_errors': state['teardown_errors'],
            'pytest_exit': returncode,
            'failed_nodes': state['failed_nodes'],
            'output_tail': _output_tail(report),
        }
        if not reported:
            outcome['diagnostics']['no_report'] = True
        elif expected is not None and sorted(nodes) != sorted(expected):
            outcome['diagnostics']['missing_nodes'] = sorted(set(expected) - set(nodes))
            outcome['diagnostics']['unexpected_nodes'] = sorted(set(nodes) - set(expected))
    return outcome


def run_tests(paths, report, *, hosted=False):
    """Run paths in a fresh process and return its outcome."""
    if isinstance(paths, str):
        paths = [paths]
    workdir = os.path.dirname(os.path.abspath(report))
    proc = _start_pytest(paths, report, workdir, hosted=hosted)
    try:
        returncode = proc.wait()
    finally:
        _kill_workers([proc])
    return _outcome(report, returncode)


def _print_progress(done, total, module, outcome, seconds):
    verdict = 'FAILED' if outcome['exit'] else 'ok'
    lines = ['[%d/%d] %s %s %.1fs' % (done, total, verdict, module, seconds)]
    details = outcome.get('diagnostics')
    if details:
        if details.get('no_report'):
            lines.append('  worker exited %d without a report' % details['pytest_exit'])
        for kind in ('failed_nodes', 'missing_nodes', 'unexpected_nodes'):
            lines.extend('  %s: %s' % (kind, node) for node in details.get(kind, ()))
        lines.append(details['output_tail'])
    print('\n'.join(lines), file=sys.stderr, flush=True)


def _run_modules(modules, expected, work, jobs, *, hosted=False):
    """Run each module in its own worker; return outcomes and seconds.

    Up to ``jobs`` ordinary modules run at once. Serial modules
    follow, one at a time, once no other module is left running.
    """
    waiting = [m for m in _longest_first(modules) if m not in SERIAL_MODULES]
    serial = [m for m in modules if m in SERIAL_MODULES]
    running = {}
    outcomes = {}
    seconds = {}
    try:
        while waiting or serial or running:
            while waiting and len(running) < jobs or serial and not waiting and not running:
                module = (waiting or serial).pop(0)
                report = os.path.join(work, 'module-%d.json' % modules.index(module))
                proc = _start_pytest([module], report, work, hosted=hosted)
                running[module] = (proc, report, time.monotonic())
            for module, (proc, report, started) in list(running.items()):
                if proc.poll() is None:
                    continue
                del running[module]
                seconds[module] = round(time.monotonic() - started, 1)
                outcomes[module] = _outcome(report, proc.returncode, expected[module])
                _print_progress(len(outcomes), len(modules), module,
                                outcomes[module], seconds[module])
            time.sleep(0.05)
    finally:
        _kill_workers([proc for proc, _report, _started in running.values()])
    return outcomes, seconds


def default_jobs():
    return min(4, os.cpu_count() or 1)


def run_lane(lane, work, *, hosted=False, jobs=None, shard=(1, 1), report=None):
    """Run one lane or shard, a process per module; return the exit code."""
    if hosted and (lane != 'compiler' or 'MOJOBPF_TEST_EVIDENCE' in os.environ):
        raise ValueError('hosted producer is only for non-release compiler validation')
    jobs = default_jobs() if jobs is None else jobs
    modules = shard_modules(lane_modules(lane), *shard)
    expected = {module: [] for module in modules}
    for node in collect(modules):
        module = node.split('::', 1)[0]
        if module not in expected:
            raise ValueError('unowned collected node: %s' % node)
        expected[module].append(node)
    outcomes, seconds = _run_modules(modules, expected, work, jobs, hosted=hosted)
    observed = [node for module in modules for node in outcomes[module]['nodes']]
    validate_ownership(modules, observed, {lane: tuple(modules)})
    results = {
        module: 'failure' if outcomes[module]['exit'] else 'success' for module in modules
    }
    summary = {
        'lane': lane,
        'modules': len(modules),
        'selected_nodes': sum(map(len, expected.values())),
        'observed_nodes': len(observed),
        'passed': sum(1 for value in results.values() if value == 'success'),
        'exit': required_result(results, tuple(modules)),
        'shard': '%d/%d' % shard,
        'jobs': jobs,
        'seconds': {module: seconds[module] for module in modules},
    }
    if hosted:
        summary.update(lane='compiler-hosted', release_qualified=False)
    failed_modules = {
        module: outcomes[module]['diagnostics'] for module in modules if outcomes[module]['exit']
    }
    if failed_modules:
        summary['failed_modules'] = failed_modules
    if os.path.exists(os.path.join(work, ATTEMPTS)):
        print('forbidden tool attempt(s) recorded', file=sys.stderr)
        summary['exit'] = 1
    if report is not None:
        with open(report, 'w', encoding='utf-8') as handle:
            json.dump(summary, handle)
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


def _shard(text):
    index, slash, count = text.partition('/')
    if not (slash and index.isdecimal() and count.isdecimal()
            and 1 <= int(index) <= int(count)):
        raise argparse.ArgumentTypeError('expected I/N with 1 <= I <= N, got %r' % text)
    return int(index), int(count)


def _jobs(text):
    if not text.isdecimal() or int(text) < 1:
        raise argparse.ArgumentTypeError('expected a positive number, got %r' % text)
    return int(text)


def _interrupt(signum, frame):
    raise KeyboardInterrupt


def main(argv=None):
    parser = argparse.ArgumentParser(prog='test_lanes.py')
    parser.add_argument('--lane', default='unit')
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--collect-only', action='store_true')
    parser.add_argument('--guard-tools', action='store_true')
    parser.add_argument('--canonical', action='store_true')
    parser.add_argument('--hosted-compiler', action='store_true',
                        help='validate the pinned hosted producer, never a release receipt')
    parser.add_argument('--jobs', type=_jobs, default=default_jobs(), metavar='N',
                        help='modules to run at once (default: %(default)s)')
    parser.add_argument('--shard', type=_shard, default=(1, 1), metavar='I/N',
                        help='run only part I of N of the lane')
    parser.add_argument('--report', metavar='PATH',
                        help='also write the summary JSON to PATH')
    args = parser.parse_args(argv)
    if args.report and os.path.exists(args.report):
        # An older verdict must not stand in for this run's.
        os.unlink(args.report)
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
    # A cancelled CI job sends SIGINT, then SIGTERM. Either stops the
    # workers, also when a shell started the runner with SIGINT ignored.
    previous = {
        number: signal.signal(number, _interrupt)
        for number in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        if args.check:
            print(json.dumps(inventory()))
            return 0
        if args.collect_only:
            print(json.dumps(collect(shard_modules(lane_modules(args.lane), *args.shard))))
            return 0
        work = tempfile.mkdtemp(prefix='lane-%s-' % args.lane)
        if args.guard_tools:
            if args.lane in GUARDED_LANES:
                install_guard(os.path.join(work, ATTEMPTS), str(ROOT))
            else:
                print(
                    'lane %s runs ownership-only under --guard-tools '
                    '(toolchain admitted by toolchains.lock.json; guest '
                    'tools by the tool-admission lease system)' % args.lane
                )
        return run_lane(args.lane, work, hosted=args.hosted_compiler,
                        jobs=args.jobs, shard=args.shard, report=args.report)
    except KeyboardInterrupt:
        print('interrupted', file=sys.stderr)
        return 130
    except (ValueError, OSError, RuntimeError) as exc:
        print('%s' % exc, file=sys.stderr)
        return 2
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


if __name__ == '__main__':
    raise SystemExit(main())
