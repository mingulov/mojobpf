# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Command line for manifests, builds, inspection and toolchain reports.

Commands (all host-side work is unprivileged; there are deliberately
no host load, run, or attach commands)::

    mojobpf build --manifest mojobpf.toml --out-dir build \\
        [--adapter adapter_service.py] [--lockfile lock.json]
        [--save-temps]
    mojobpf check --manifest mojobpf.toml [--adapter adapter_service.py]
        [--lockfile lock.json] [--json]
    mojobpf doctor [--lockfile lock.json] [--json] [--strict]
    mojobpf lock [--output toolchains.local.lock.json] [--force]
    mojobpf inspect [--object prog.bpf.o | prog.bpf.o]
        [--profile linux-bpfel-v3] [--source-license S --kernel-license K]
        [--json] [--report-only]
    mojobpf verify --kernel [--object prog.bpf.o | prog.bpf.o]
        [--release RELEASE] [--accelerator tcg|kvm] [--vng PATH]
        [--kernels-lock LOCK] [--keep-evidence]
        [--pin-path PATH] [--prog-type xdp] [--map-type TYPE]...
        [--trace-event CAT:NAME] [--require-btf auto|yes|no]
        [--kernel-btf PATH] [--as-user USER] [--timeout SECS]
        [--output PATH] [--json]
    mojobpf test --suite SUITE [--suite-path DIR] [--require-kernel]

``build`` compiles every program in the manifest through the reusable
:func:`mojobpf.build.build_project` interface and publishes the
objects plus the provenance sidecar. Tools are admitted against the
lockfile before anything compiles. Without ``--adapter`` the
packaged adapter service is used, so installed builds need no
repository-relative paths; an explicit path still selects any other
service. ``check`` validates the manifest, the target profile and
toolchain discovery without writing outputs; without ``--lockfile``
it reports discovery only and says so (pins not validated), while
with ``--lockfile`` it additionally validates the lockfile match.
``doctor`` is informational discovery by default: it reports the
tool and SDK versions, platform, toolchain availability, versions,
observed lockfile status, target candidates and kernel-test
capability without changing anything, always exits 0, and never
qualifies pins. ``doctor --strict`` instead gates: it exits
nonzero when a required tool, or one of the two that a build runs
(``mojobpf-lower`` and ``opt``), is
missing or unsupported (with ``--lockfile``, pins are qualified
too), for scripts that must not mistake discovery for readiness.
Apart from strict mode, only ``check``/``build`` with
``--lockfile`` qualify pins. ``lock`` records the tools on ``PATH``
and the packaged adapter in a lockfile for local builds.
``inspect`` describes one object file against a target profile;
with both license flags it
additionally runs the declaration gate and judges the object,
otherwise it only reports. ``verify --kernel`` boots one
disposable guest through the ``vng`` runner, loads the object there,
unloads it again, and classifies loader versus verifier failures; it
never loads on the host, never test-runs, and never attaches a hook.
It uses the ``vng``, QEMU and kernel of this machine; ``--release``
names another kernel and ``--kernels-lock`` enforces pinned tools.
``test`` runs one project test suite from the checked-out
``tests/`` tree (a developer command, not a qualification gate).

Entry (installed console script)::

    mojobpf <command> ...

(from a checkout, ``PYTHONPATH=src python3 -m mojobpf.cli`` from the
repository root behaves the same).

Supported platform: Linux. Any other operating system is refused
with exit 3 before any command runs (``--help`` still works).

Exit codes: 0 for successful requested work, 2 for usage or manifest
errors, 3 for an unavailable environment (unsupported platform,
missing or broken build tools, lockfile mismatch, missing packaged
adapter, or a ``verify --kernel`` guest that cannot host the object),
4 for a compile, structural, or declaration failure,
5 when ``verify --kernel`` proves the object failed to load,
whether the loader or the kernel verifier rejected it (MBPF501
names a loader rejection, MBPF502 a verifier rejection), 6 when
``test`` ran its suite and the suite failed (MBPF601),
130 when interrupted (the build path already
removed its partial outputs and kept no partial result; the verify
path already killed the guest runner group and removed its owned
staging unless ``--keep-evidence`` was given).

``verify --kernel`` setup failures are usage failures (exit 2),
not environment failures: a bad flag value, a missing or unreadable
object, an unavailable runner (missing or refused ``vng`` chain),
a kernel image or KVM device this user cannot open, a missing or
unreadable kernels lock, an unlisted release/lane, or
a refused spawn all exit 2 with the cause on stderr. Any failure
after the runner spawns exits 3: a runner that exits before
producing any guest transcript (no guest kernel observed),
preflight unavailable, timeout, permission-denied load, or a
runner fault later in the run; a kernel-verifier rejection and a
loader rejection both exit 5, told apart by MBPF502/MBPF501.

Standard library only.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import tempfile
import platform
import re
import shutil
import subprocess
import sys

from . import __version__ as TOOL_VERSION
from .build import (
    ADAPTER_SIBLING_FILES,
    BuildRequest,
    admit_adapter,
    build_project,
    default_adapter_path,
)
from .diagnostics import Diagnostic
from .evidence import publication_recovery
from .execution import filter_spawn_ambient
from .inspect import InspectionError, inspect_object, verify_object
from .manifest import (
    SUPPORTED_PROFILE_IDS,
    STABLE_PROFILE_IDS,
    ManifestError,
    ProfileError,
    lookup_profile,
    parse_manifest,
)
from .sdk import SDK_VERSION
from .toolchain import (
    GATED_TOOLS,
    TOOL_PRESENT,
    ToolchainConfig,
    ToolInfo,
    find_lowerer,
    find_opt,
    local_lock_document,
    opt_problem,
    probe_toolchain,
)
from .verify import VerifyError, VerifyInterrupted, VerifyRequest

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_ENVIRONMENT = 3
EXIT_COMPILE = 4
EXIT_VERIFY_LOADER = 5
EXIT_TEST = 6
EXIT_INTERRUPTED = 130

# Diagnostic codes that mean the manifest (or its profile request)
# is unusable: exit 2. MBPF212 is excluded from that set (it
# stays a compile failure, exit 4): a malformed adapter
# response or driver-built bad request is not a
# manifest-meaning error. Every other failure code also exits
# 4 through _build_exit_code's fallthrough; only the codes
# below (and MBPF102/104 pin/lockfile problems, exit 3)
# divert from it.
MANIFEST_EXIT_CODES = frozenset(
    ["MBPF101"]
    + ["MBPF%03d" % code for code in range(201, 212)]
    + ["MBPF%03d" % code for code in range(213, 218)]
)
ENVIRONMENT_EXIT_CODES = frozenset(["MBPF102", "MBPF103", "MBPF104"])


def _format_diagnostic(diagnostic) -> str:
    parts = [
        "%s (%s/%s): %s"
        % (
            diagnostic.code,
            diagnostic.stage,
            diagnostic.severity,
            diagnostic.explanation,
        )
    ]
    if diagnostic.location:
        parts.append("location: %s" % diagnostic.location)
    if diagnostic.remedy:
        parts.append("remedy: %s" % diagnostic.remedy)
    return "; ".join(parts)


def _build_exit_code(result) -> int:
    if result.success:
        return EXIT_OK
    for diagnostic in result.diagnostics:
        code = diagnostic.code
        if code in MANIFEST_EXIT_CODES:
            return EXIT_USAGE
        if code in ENVIRONMENT_EXIT_CODES:
            return EXIT_ENVIRONMENT
    return EXIT_COMPILE


def _command_build(args) -> int:
    adapter = args.adapter
    if adapter is None:
        adapter = default_adapter_path()
        if not os.path.isfile(adapter):
            sys.stderr.write(
                "mojobpf build: packaged adapter not found at %s; "
                "reinstall the mojobpf package or pass --adapter\n"
                % adapter
            )
            return EXIT_ENVIRONMENT
    try:
        request = BuildRequest(
            manifest_path=args.manifest,
            out_dir=args.out_dir,
            adapter_path=adapter,
            save_temps=args.save_temps,
            lockfile_path=args.lockfile,
        )
    except ValueError as exc:
        sys.stderr.write("mojobpf build: %s\n" % exc)
        return EXIT_USAGE
    try:
        result = build_project(request)
    except KeyboardInterrupt as interrupted:
        recovery = publication_recovery(interrupted)
        if recovery is not None and not recovery.complete:
            sys.stderr.write(
                "mojobpf build: interrupted; rollback incomplete: "
                "predecessors not restored: %s; restore them from "
                "the retained recovery backups, then republish\n"
                % "; ".join(recovery.failures)
            )
        else:
            sys.stderr.write(
                "mojobpf build: interrupted; partial outputs removed, "
                "no partial result kept\n"
            )
        return EXIT_INTERRUPTED
    if result.success:
        for artifact in result.artifacts:
            sys.stdout.write(
                "built %s (%d bytes, sha256 %s)\n"
                % (artifact.path, artifact.size, artifact.sha256)
            )
        if result.work_dir is not None:
            sys.stdout.write("temps kept at %s\n" % result.work_dir)
        for diagnostic in result.diagnostics:
            sys.stdout.write("%s\n" % _format_diagnostic(diagnostic))
        return EXIT_OK
    for diagnostic in result.diagnostics:
        sys.stderr.write("%s\n" % _format_diagnostic(diagnostic))
    if result.work_dir is not None:
        sys.stderr.write("temps kept at %s\n" % result.work_dir)
    return _build_exit_code(result)


def _command_check(args) -> int:
    try:
        manifest = parse_manifest(args.manifest)
    except (ManifestError, ProfileError) as exc:
        sys.stderr.write("%s\n" % _format_diagnostic(exc.diagnostic))
        return EXIT_USAGE
    # Build absolutizes request paths before admission; check must
    # probe the same spelling, or pin-refusal locations differ
    # between the verbs for a relative --lockfile.
    lockfile = (
        None if args.lockfile is None
        else os.path.abspath(args.lockfile)
    )
    report = probe_toolchain(ToolchainConfig(lockfile_path=lockfile, for_build=True))
    if args.lockfile is None and not args.json:
        # Discovery without validation must say so on every path:
        # automation must never mistake "ran fine" for "qualified".
        for diagnostic in report.diagnostics:
            if diagnostic.code == "MBPF105":
                sys.stderr.write(
                    "%s\n" % _format_diagnostic(diagnostic)
                )
    # Only gated tools fail the verdict: the ambient python
    # observation is reported on every path but never gates, so
    # check and build (which admits the same gated set) agree on
    # one lockfile plus environment.
    broken = [
        tool
        for tool in report.tools
        if tool.name in GATED_TOOLS and tool.status != "present"
    ]
    compile_result = None
    adapter_missing = False
    if args.lockfile is not None and not broken and report.supported:
        # Compilation needs admitted tools, so it runs only with a
        # lockfile; without one check stays a discovery probe.
        adapter = args.adapter
        if adapter is None:
            adapter = default_adapter_path()
            if not os.path.isfile(adapter):
                adapter_missing = True
        if not adapter_missing:
            scratch = tempfile.mkdtemp(prefix="mojobpf-check-")
            try:
                compile_result = build_project(
                    BuildRequest(
                        manifest_path=args.manifest,
                        out_dir=scratch,
                        adapter_path=adapter,
                        lockfile_path=args.lockfile,
                    )
                )
            finally:
                shutil.rmtree(scratch, ignore_errors=True)
    if args.json:
        if compile_result is None:
            compile_verdict = None
        else:
            compile_verdict = {
                "success": compile_result.success,
                "diagnostics": [
                    _format_diagnostic(item)
                    for item in compile_result.diagnostics
                ],
            }
        sys.stdout.write(
            json.dumps(
                {
                    "manifest": dataclasses.asdict(manifest),
                    "toolchain": dataclasses.asdict(report),
                    "compile": compile_verdict,
                },
                indent=2,
                sort_keys=True,
            )
        )
        sys.stdout.write("\n")
    else:
        sys.stdout.write(
            "manifest OK: %s (profile %s, %d program(s), %d map(s))\n"
            % (
                manifest.manifest_path,
                manifest.target.profile,
                len(manifest.programs),
                len(manifest.maps),
            )
        )
        for tool in report.tools:
            if tool.status == "present":
                # A present tool with no version was rejected
                # before its version probe ran (pin mismatch or
                # refused probing): say so instead of "None".
                version = (
                    tool.version
                    if tool.version is not None
                    else "version unknown: not probed"
                )
                sys.stdout.write(
                    "tool %s: present (%s)\n" % (tool.name, version)
                )
            else:
                sys.stdout.write("tool %s: %s\n" % (tool.name, tool.status))
        if args.lockfile is None:
            # Discovery without compilation must say so on stdout
            # too: exit 0 here never means "compiles".
            sys.stdout.write(
                "compile: skipped (no lockfile supplied; pass "
                "--lockfile to compile)\n"
            )
    # A broken tool must not hide pin/lock refusals for the
    # remaining tools (and vice versa): with a lockfile every
    # toolchain finding reports, in report order. Per-diagnostic
    # lines match build's for tool faults; cross-class ordering
    # is unspecified, and pre-admission failures (unloadable
    # lockfile, failed distribution binding) report discovery
    # state here while build fails fast.
    if broken and args.lockfile is None:
        if not args.json:
            for diagnostic in report.diagnostics:
                if diagnostic.code == "MBPF103":
                    sys.stderr.write(
                        "%s\n" % _format_diagnostic(diagnostic)
                    )
        return EXIT_ENVIRONMENT
    if args.lockfile is not None and (
        broken or not report.supported
    ):
        if not args.json:
            for diagnostic in report.diagnostics:
                if diagnostic.code in (
                    "MBPF102", "MBPF103", "MBPF104", "MBPF105",
                ):
                    sys.stderr.write(
                        "%s\n" % _format_diagnostic(diagnostic)
                    )
        return EXIT_ENVIRONMENT
    if broken:
        # Unreachable while supported requires every gated tool
        # present, but a future verdict change must not compile
        # with broken tools by falling through.
        return EXIT_ENVIRONMENT
    if adapter_missing:
        sys.stderr.write(
            "mojobpf check: packaged adapter not found; "
            "reinstall the mojobpf package or pass --adapter\n"
        )
        return EXIT_ENVIRONMENT
    if compile_result is not None:
        if compile_result.success:
            if not args.json:
                sys.stdout.write(
                    "compile OK: %s (%d program(s))\n"
                    % (manifest.manifest_path, len(manifest.programs))
                )
                for diagnostic in compile_result.diagnostics:
                    sys.stdout.write(
                        "%s\n" % _format_diagnostic(diagnostic)
                    )
            return EXIT_OK
        if not args.json:
            for diagnostic in compile_result.diagnostics:
                sys.stderr.write(
                    "%s\n" % _format_diagnostic(diagnostic)
                )
        return _build_exit_code(compile_result)
    # Lockfile-less discovery never compiles, so it never passes: the
    # check contract permits nonzero-or-MBPF105, and requires check to
    # fail (not pass) when no compilation proof exists. Discovery lines
    # above still print; only the verdict says unqualified.
    sys.stderr.write(
        "mojobpf check: no lockfile supplied; toolchain pins "
        "unvalidated (MBPF105); pass --lockfile to compile\n"
    )
    return EXIT_ENVIRONMENT


def _package_dir() -> str:
    return os.path.dirname(os.path.abspath(__file__))


def _lowering_tool_fields(tool: ToolInfo) -> dict:
    return {
        "path": tool.path,
        "sha256": tool.sha256,
        "status": tool.status,
        "version": tool.version,
    }


def _command_doctor(args) -> int:
    # Same spelling as check/build: pin locations stay
    # comparable across verbs for a relative --lockfile.
    lockfile = (
        None if args.lockfile is None
        else os.path.abspath(args.lockfile)
    )
    report = probe_toolchain(ToolchainConfig(lockfile_path=lockfile))
    guest_tool = shutil.which("vng")
    kernel_capable = guest_tool is not None
    host = "%s/%s" % (sys.platform, platform.machine())
    gated_bad = [
        tool
        for tool in report.tools
        if tool.name in GATED_TOOLS and tool.status != "present"
    ]
    unqualified = args.lockfile is not None and not report.supported
    lowerer, lowerer_problem = find_lowerer()
    opt = find_opt()
    # A build runs these two, so it fails without them.
    build_problems = [
        problem for problem in (lowerer_problem, opt_problem(opt))
        if problem is not None
    ]
    if args.lockfile is not None and report.supported:
        # The lock file also pins the packaged adapter.
        admit_adapter(default_adapter_path(), lockfile, build_problems)
    not_ready = gated_bad or unqualified or build_problems
    if args.json:
        sys.stdout.write(
            json.dumps(
                {
                    "mojobpf_version": TOOL_VERSION,
                    "sdk_version": SDK_VERSION,
                    "package_path": _package_dir(),
                    "platform": host,
                    "discovery_only": not args.strict,
                    "toolchain": dataclasses.asdict(report),
                    "lowerer": _lowering_tool_fields(lowerer),
                    "opt": _lowering_tool_fields(opt),
                    "kernel_test_runner": guest_tool,
                    "kernel_test_capable": kernel_capable,
                },
                indent=2,
                sort_keys=True,
            )
        )
        sys.stdout.write("\n")
        if args.strict and not_ready:
            return EXIT_ENVIRONMENT
        return EXIT_OK
    sys.stdout.write("mojobpf doctor\n")
    if not (args.strict and args.lockfile is not None):
        # Strict mode with a lockfile genuinely gates on pins,
        # so the never-qualifies disclaimer would contradict it.
        sys.stdout.write(
            "informational discovery only: pins are qualified by "
            "check/build with --lockfile, never here\n"
        )
    if args.strict:
        if args.lockfile is None:
            sys.stdout.write(
                "strict: gating on required-tool presence only "
                "(no lockfile supplied; pass --lockfile to also "
                "qualify pins)\n"
            )
        else:
            sys.stdout.write(
                "strict: gating on required tools (presence and "
                "lockfile pins)\n"
            )
    else:
        sys.stdout.write(
            "exit 0 does not mean ready: pass --strict to gate "
            "on this report\n"
        )
    sys.stdout.write(
        "mojobpf %s (sdk %s) at %s\n"
        % (TOOL_VERSION, SDK_VERSION, _package_dir())
    )
    sys.stdout.write("platform: %s\n" % host)
    for tool in report.tools:
        if tool.status == "present":
            # As in check: a present tool with no version was
            # rejected before its version probe ran.
            version = (
                tool.version
                if tool.version is not None
                else "version unknown: not probed"
            )
            sys.stdout.write(
                "tool %s: present %s at %s\n"
                % (tool.name, version, tool.path)
            )
        else:
            sys.stdout.write("tool %s: %s\n" % (tool.name, tool.status))
    for tool in (lowerer, opt):
        if tool.status == TOOL_PRESENT:
            sys.stdout.write(
                "tool %s: present %s at %s (sha256 %s)\n"
                % (
                    tool.name, tool.version or "version unknown",
                    tool.path, tool.sha256 or "unreadable",
                )
            )
        else:
            sys.stdout.write("tool %s: %s\n" % (tool.name, tool.status))
    for problem in build_problems:
        sys.stdout.write(
            "note: a build will fail: %s; %s\n"
            % (problem.explanation, problem.remedy)
        )
    if not os.environ.get("MODULAR_HOME"):
        sys.stdout.write(
            "note: MODULAR_HOME is not set; if mojo cannot find its "
            "standard library, export it from the Mojo environment\n"
        )
    if args.lockfile is not None:
        if args.strict:
            qualifier = "gating this verdict"
        else:
            qualifier = (
                "observed; qualification verdicts "
                "come from check/build"
            )
        sys.stdout.write(
            "lockfile %s: %s (%s)\n"
            % (lockfile, report.lockfile_status, qualifier)
        )
    sys.stdout.write(
        "target candidates: %s\n"
        % ", ".join(
            profile_id
            if profile_id in STABLE_PROFILE_IDS
            else "%s (preview)" % profile_id
            for profile_id in SUPPORTED_PROFILE_IDS
        )
    )
    if kernel_capable:
        sys.stdout.write(
            "kernel tests: runner available at %s\n" % guest_tool
        )
    else:
        sys.stdout.write(
            "kernel tests: no runner on PATH "
            "(compile-only work is unaffected)\n"
        )
    # As in check: one fault class must not hide another.
    if args.strict and not_ready:
        for diagnostic in report.diagnostics:
            if diagnostic.code in (
                "MBPF102", "MBPF103", "MBPF104", "MBPF105",
            ):
                sys.stderr.write(
                    "%s\n" % _format_diagnostic(diagnostic)
                )
        for problem in build_problems:
            sys.stderr.write("%s\n" % _format_diagnostic(problem))
        return EXIT_ENVIRONMENT
    return EXIT_OK


def _command_lock(args) -> int:
    report = probe_toolchain(ToolchainConfig())
    faults = [
        item for item in report.diagnostics if item.code == "MBPF103"
    ]
    if faults:
        for diagnostic in faults:
            sys.stderr.write("%s\n" % _format_diagnostic(diagnostic))
        return EXIT_ENVIRONMENT
    document = local_lock_document(
        report, default_adapter_path(), ADAPTER_SIBLING_FILES
    )
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    try:
        # "x" also refuses a dangling link, unlike an exists() check.
        with open(
            args.output, "w" if args.force else "x", encoding="utf-8"
        ) as handle:
            handle.write(text)
    except FileExistsError:
        sys.stderr.write(
            "mojobpf lock: %s exists; review it, then pass --force to "
            "replace it\n" % args.output
        )
        return EXIT_USAGE
    except OSError as exc:
        sys.stderr.write("mojobpf lock: %s\n" % exc)
        return EXIT_USAGE
    sys.stdout.write("locked %s\n" % args.output)
    for name, pin in document["tools"].items():
        sys.stdout.write("  %s: %s\n" % (name, pin["version"]))
    return EXIT_OK


def _command_inspect(args) -> int:
    if args.object_pos and args.object:
        sys.stderr.write(
            "mojobpf inspect: --object and OBJECT are mutually exclusive\n"
        )
        return EXIT_USAGE
    args.object = args.object or args.object_pos
    if args.object is None:
        sys.stderr.write(
            "mojobpf inspect: one of --object or OBJECT is required\n"
        )
        return EXIT_USAGE
    try:
        profile = lookup_profile(args.profile)
    except ProfileError as exc:
        sys.stderr.write("%s\n" % _format_diagnostic(exc.diagnostic))
        return EXIT_USAGE
    if (args.source_license is None) != (args.kernel_license is None):
        sys.stderr.write(
            "mojobpf inspect: --source-license and --kernel-license "
            "must be given together\n"
        )
        return EXIT_USAGE
    try:
        if args.source_license is None:
            result = inspect_object(args.object, profile)
        else:
            result = verify_object(
                args.object,
                profile,
                args.source_license,
                args.kernel_license,
            )
    except InspectionError as exc:
        sys.stderr.write("%s\n" % _format_diagnostic(exc.diagnostic))
        return EXIT_COMPILE
    if args.json:
        sys.stdout.write(
            json.dumps(result.to_dict(), indent=2, sort_keys=True)
        )
        sys.stdout.write("\n")
    else:
        sys.stdout.write(
            "object %s (profile %s): %s\n"
            % (
                args.object,
                result.profile_id,
                "ok" if result.ok else "findings present",
            )
        )
        for bucket in (
            result.structural, result.unsupported, result.license,
        ):
            for diagnostic in bucket:
                sys.stdout.write(
                    "%s\n" % _format_diagnostic(diagnostic)
                )
        for observation in result.observations:
            if observation.location:
                sys.stdout.write(
                    "observation %s: %s\n"
                    % (observation.location, observation.explanation)
                )
            else:
                sys.stdout.write(
                    "observation: %s\n" % observation.explanation
                )
    if args.source_license is None:
        return (
            EXIT_OK
            if (result.ok or args.report_only)
            else EXIT_COMPILE
        )
    # The declaration gate ignores --report-only deliberately: a
    # license-pair mismatch means the object misdeclares its own
    # grant, which scripts must never read as success.
    return EXIT_OK if result.ok else EXIT_COMPILE


def _command_verify(args) -> int:
    from .verify import (
        format_summary,
        run_verification,
        verification_diagnostic,
    )

    if args.object_pos and args.object:
        sys.stderr.write(
            "mojobpf verify: --object and OBJECT are mutually exclusive\n"
        )
        return EXIT_USAGE
    args.object = args.object or args.object_pos
    if args.object is None:
        sys.stderr.write(
            "mojobpf verify: one of --object or OBJECT is required\n"
        )
        return EXIT_USAGE
    try:
        request = VerifyRequest(
            object_path=args.object,
            release=args.release,
            accelerator=args.accelerator,
            vng_path=args.vng,
            pin_path=args.pin_path,
            prog_type=args.prog_type,
            map_types=tuple(args.map_type or ()),
            trace_event=args.trace_event,
            require_btf=args.require_btf,
            kernel_btf=args.kernel_btf,
            as_user=args.as_user,
            timeout=args.timeout,
            kernels_lock=args.kernels_lock,
            keep_evidence=args.keep_evidence,
        )
    except VerifyError as exc:
        sys.stderr.write("mojobpf verify: %s\n" % exc)
        return EXIT_USAGE
    try:
        result = run_verification(request)
    except VerifyError as exc:
        sys.stderr.write("mojobpf verify: %s\n" % exc)
        return EXIT_USAGE
    except VerifyInterrupted as exc:
        sys.stderr.write("mojobpf verify: %s\n" % exc)
        return EXIT_INTERRUPTED
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as exc:
            sys.stderr.write(
                "mojobpf verify: cannot write --output %r: %s\n"
                % (args.output, exc)
            )
            return EXIT_USAGE
    if args.json:
        sys.stdout.write(text)
    else:
        sys.stdout.write(format_summary(result))
    status = result.get("status")
    classification = result.get("classification")
    if status == "pass":
        return EXIT_OK
    if classification == "environment":
        # Unavailable preflight, timeout, interruption fallout, and
        # permission-denied loads are all environment outcomes.
        return EXIT_ENVIRONMENT
    if status == "load-failed":
        diagnostic = verification_diagnostic(result)
        if diagnostic is not None:
            sys.stderr.write(
                "%s\n" % _format_diagnostic(diagnostic)
            )
        return EXIT_VERIFY_LOADER
    return EXIT_ENVIRONMENT


def _pytest_executed(output: str) -> bool:
    """Return True when pytest output records executed tests.

    Counts ``passed``/``xfailed``/``xpassed`` outcomes from the
    summary counts; a run with none of those (all skipped, or
    nothing collected) executed nothing. ``xfail(run=False)``
    cases never execute but still count as ``xfailed``, so each
    ``XFAIL ... [NOTRUN]`` summary line (present under ``-rA``)
    cancels one ``xfailed`` count. Counts are read only from the
    final ``... in Ns`` counts line (pytest appends ``(H:MM:SS)``
    for runs of a minute or more): skip reasons and test IDs are
    free text and must never fabricate execution proof. A suite
    may suppress the summary section through its own ini, so an
    ``xfailed`` count with no matching ``XFAIL`` line is blind,
    not executed: under ``--require-kernel`` the caller demands
    proof of execution, and missing proof fails closed.
    Unparseable output counts as not executed.
    """
    counts = ""
    for line in output.splitlines():
        if re.search(
            r" in \d+(\.\d+)?s(\s+\([^)]*\))?\s*(=+)?$", line
        ):
            counts = line
    passed = sum(
        int(match.group(1))
        for match in re.finditer(r"(\d+)\s+passed", counts)
    )
    xpassed = sum(
        int(match.group(1))
        for match in re.finditer(r"(\d+)\s+xpassed", counts)
    )
    xfailed = sum(
        int(match.group(1))
        for match in re.finditer(r"(\d+)\s+xfailed", counts)
    )
    xfail_lines = sum(
        1
        for line in output.splitlines()
        if line.startswith("XFAIL ")
    )
    notrun = sum(
        1
        for line in output.splitlines()
        if line.startswith("XFAIL ") and "[NOTRUN]" in line
    )
    evidenced = xfailed == 0 or xfail_lines >= xfailed
    return (
        passed >= 1
        or xpassed >= 1
        or ((xfailed - notrun) >= 1 and evidenced)
    )


def _pytest_env_only_failures(output: str) -> bool:
    """Return True when every pytest failure names EnvironmentFailure.

    Suites report unavailable tooling by raising ``EnvironmentFailure``
    from bodies or fixtures, which pytest records as FAILED/ERROR lines
    whose description starts with the (possibly qualified) exception
    name. When at least one such line exists and every outcome line
    raises that exception (a mere mention, such as ``Failed: DID NOT
    RAISE <class ...EnvironmentFailure>``, is a behavioral failure),
    the run proves nothing about the code under test: the environment
    was unavailable. Any other failure, or no outcome lines at all,
    is not env-only.
    """
    outcome_lines = [
        line
        for line in output.splitlines()
        if line.startswith(("FAILED", "ERROR"))
    ]
    if not outcome_lines:
        return False
    for line in outcome_lines:
        _head, separator, exception = line.partition(" - ")
        if not separator or not re.match(
            r"(?:[\w.<>]+\.)?EnvironmentFailure(?::|$)", exception
        ):
            return False
    return True


def _default_suite_root() -> str:
    return os.path.join(
        os.path.dirname(os.path.dirname(_package_dir())), "tests"
    )


def _command_test(args) -> int:
    suite = args.suite
    if (
        os.sep in suite
        or (os.altsep is not None and os.altsep in suite)
        or ".." in suite
    ):
        sys.stderr.write(
            "mojobpf test: invalid suite name %r\n" % (suite,)
        )
        return EXIT_USAGE
    root = (
        args.suite_path
        if args.suite_path is not None
        else _default_suite_root()
    )
    suitedir = os.path.join(root, suite)
    if not os.path.isdir(suitedir):
        sys.stderr.write(
            "mojobpf test: suite '%s' not found at %s\n"
            % (suite, suitedir)
        )
        if args.suite_path is None:
            sys.stderr.write(
                "mojobpf test: the test corpus ships with the "
                "project checkout, not the installed package; "
                "pass --suite-path\n"
            )
        return EXIT_USAGE
    if suite == "kernel" and shutil.which("vng") is None:
        if args.require_kernel:
            sys.stderr.write(
                "mojobpf test: suite 'kernel' requires the vng "
                "guest runner on PATH (--require-kernel)\n"
            )
            return EXIT_ENVIRONMENT
        sys.stderr.write(
            "mojobpf test: suite 'kernel' skipped: vng guest "
            "runner not on PATH\n"
        )
        return EXIT_ENVIRONMENT
    try:
        import pytest  # noqa: F401
    except ImportError:
        sys.stderr.write(
            "mojobpf test: pytest is not installed; cannot run "
            "suite '%s'\n" % (suite,)
        )
        return EXIT_ENVIRONMENT
    # COLUMNS defeats pytest's summary-line truncation: the env-only
    # classifier below matches exception names in FAILED/ERROR lines,
    # and a truncated "EnvironmentFai..." would misclassify. The
    # ambient is filtered to the spawn allowlist; COLUMNS is an
    # explicit code-specified extra and bypasses it.
    env = filter_spawn_ambient(os.environ)
    env["COLUMNS"] = "1000"
    command = [
        sys.executable, "-m", "pytest", suitedir,
        "-q", "-p", "no:cacheprovider",
    ]
    if args.require_kernel and suite == "kernel":
        # -rA lists XFAIL lines so _pytest_executed can tell
        # run-and-failed xfails from never-executed ones.
        command.append("-rA")
    proc = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )
    sys.stdout.write(proc.stdout)
    if proc.returncode == 0:
        if (
            args.require_kernel
            and suite == "kernel"
            and not _pytest_executed(proc.stdout)
        ):
            sys.stderr.write(
                "mojobpf test: suite 'kernel' requires executed "
                "kernel tests (--require-kernel), but no test "
                "executed\n"
            )
            return EXIT_ENVIRONMENT
        return EXIT_OK
    if _pytest_env_only_failures(proc.stdout):
        sys.stderr.write(
            "mojobpf test: suite '%s' could not run: every "
            "failure is environmental (EnvironmentFailure); "
            "no test verdict was reached\n" % (suite,)
        )
        return EXIT_ENVIRONMENT
    sys.stderr.write(
        "%s\n"
        % _format_diagnostic(
            Diagnostic(
                code="MBPF601",
                stage="test.run",
                severity="error",
                explanation=(
                    "test suite '%s' failed (pytest exit %d); "
                    "the full suite output is shown above"
                    % (suite, proc.returncode)
                ),
                location=suitedir,
                remedy="fix the failing tests and re-run mojobpf test",
            )
        )
    )
    return EXIT_TEST


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mojobpf", description="MojoBPF build driver"
    )
    # Exits during parsing, so it works with no subcommand even
    # though a subcommand is otherwise required.
    parser.add_argument(
        "--version",
        action="version",
        version="mojobpf %s (sdk %s)" % (TOOL_VERSION, SDK_VERSION),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build", help="build a project manifest")
    build.add_argument("--manifest", required=True, help="manifest file")
    build.add_argument("--out-dir", required=True, help="output directory")
    build.add_argument(
        "--adapter",
        default=None,
        help="adapter service script "
        "(default: the packaged adapter)",
    )
    build.add_argument(
        "--lockfile",
        default=None,
        help="pinned toolchain lockfile for tool admission "
        "(required: the build fails without one)",
    )
    build.add_argument(
        "--save-temps",
        action="store_true",
        help="keep the per-build work directory",
    )
    build.set_defaults(func=_command_build)

    check = sub.add_parser(
        "check", help="validate a manifest and the toolchain"
    )
    check.add_argument("--manifest", required=True, help="manifest file")
    check.add_argument(
        "--adapter",
        default=None,
        help="adapter service script "
        "(default: the packaged adapter)",
    )
    check.add_argument(
        "--lockfile",
        default=None,
        help="pinned toolchain lockfile to validate against "
        "(default: none; discovery without validation)",
    )
    check.add_argument(
        "--json", action="store_true", help="print a JSON report"
    )
    check.set_defaults(func=_command_check)

    doctor = sub.add_parser("doctor", help="report toolchain status")
    doctor.add_argument(
        "--lockfile",
        default=None,
        help="pinned toolchain lockfile to match against "
        "(default: none; discovery only)",
    )
    doctor.add_argument(
        "--json", action="store_true", help="print a JSON report"
    )
    doctor.add_argument(
        "--strict",
        action="store_true",
        help="exit nonzero when a required tool is missing or "
        "unsupported (with --lockfile, pins are qualified too; "
        "without one, presence is gated and pins stay unvalidated)",
    )
    doctor.set_defaults(func=_command_doctor)

    lock = sub.add_parser(
        "lock",
        help="pin the local tools for build --lockfile",
        description="record the tools on PATH and the packaged "
        "adapter in a lockfile for local builds; check first that "
        "you trust those tools",
    )
    lock.add_argument(
        "--output",
        default="toolchains.local.lock.json",
        help="lockfile to create (default: %(default)s)",
    )
    lock.add_argument(
        "--force", action="store_true", help="replace an existing file"
    )
    lock.set_defaults(func=_command_lock)

    inspect = sub.add_parser(
        "inspect", help="describe an object file against a profile"
    )
    inspect.add_argument(
        "--object", required=False, help="object file to inspect"
    )
    inspect.add_argument(
        "object_pos",
        nargs="?",
        default=None,
        help="object file to inspect (positional alias for --object)",
    )
    inspect.add_argument(
        "--profile",
        default="linux-bpfel-v3",
        help="target profile (default: linux-bpfel-v3)",
    )
    inspect.add_argument(
        "--source-license",
        default=None,
        help="declared source grant "
        "(with --kernel-license, runs the declaration gate)",
    )
    inspect.add_argument(
        "--kernel-license",
        default=None,
        help="declared kernel license string "
        "(with --source-license, runs the declaration gate)",
    )
    inspect.add_argument(
        "--json", action="store_true", help="print a JSON report"
    )
    inspect.add_argument(
        "--report-only",
        action="store_true",
        help="print findings but exit 0 even when findings are "
        "present (license declaration-gate failures still exit "
        "non-zero)",
    )
    inspect.set_defaults(func=_command_inspect)

    verify = sub.add_parser(
        "verify",
        help="load/unload an object in a disposable guest (never attach)",
        description="load and unload an object in a disposable virtual "
        "machine, with your own vng and QEMU and this machine's kernel. "
        "Nothing is loaded on the host, run or attached.",
    )
    verify.add_argument(
        "--kernel",
        action="store_true",
        required=True,
        help="run the guest load-and-unload check",
    )
    verify.add_argument(
        "--object",
        required=False,
        help="object file to load in the guest",
    )
    verify.add_argument(
        "object_pos",
        nargs="?",
        default=None,
        help="object file to load (positional alias for --object)",
    )
    verify.add_argument(
        "--release",
        default=None,
        help="upstream kernel for vng to fetch, such as v6.12, or an "
        "installed release (default: $MOJOBPF_VNG_RELEASE or this "
        "machine's own kernel; v6.12 with --kernels-lock)",
    )
    verify.add_argument(
        "--accelerator",
        default=None,
        choices=("tcg", "kvm"),
        help="guest acceleration (default: kvm when you can open "
        "/dev/kvm, else tcg; tcg with --kernels-lock)",
    )
    verify.add_argument(
        "--vng",
        default=None,
        help="runner binary (default: vng on PATH)",
    )
    verify.add_argument(
        "--kernels-lock",
        default=None,
        metavar="LOCK",
        help="accept only the vng and QEMU that this lockfile pins, "
        "and only a release that it lists (default: use your own vng "
        "and QEMU, unpinned)",
    )
    verify.add_argument(
        "--keep-evidence",
        action="store_true",
        help="keep the owned stage and PATH farm instead of "
        "removing them (default: remove on success, failure "
        "and interruption)",
    )
    verify.add_argument(
        "--local-run",
        action="store_true",
        # Once chose what is now the default. Kept for old scripts.
        help=argparse.SUPPRESS,
    )
    verify.add_argument(
        "--pin-path",
        default="/sys/fs/bpf/mojobpf_verify",
        help="guest pin path for the load",
    )
    verify.add_argument(
        "--prog-type",
        default="xdp",
        help="required guest program type "
        "(preflight; default: xdp)",
    )
    verify.add_argument(
        "--map-type",
        dest="map_type",
        action="append",
        default=None,
        help="required guest map type (preflight; repeatable)",
    )
    verify.add_argument(
        "--trace-event",
        default=None,
        help="required guest trace event as category:name (preflight)",
    )
    verify.add_argument(
        "--require-btf",
        default="auto",
        choices=("auto", "yes", "no"),
        help="require guest kernel BTF (auto: when the object "
        "carries BTF sections)",
    )
    verify.add_argument(
        "--kernel-btf",
        default="/sys/kernel/btf/vmlinux",
        help="guest kernel BTF path to check",
    )
    verify.add_argument(
        "--as-user",
        default=None,
        help="load as this guest user instead of root",
    )
    verify.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="guest command budget in seconds",
    )
    verify.add_argument(
        "--output", default=None, help="write the JSON result here too"
    )
    verify.add_argument(
        "--json", action="store_true", help="print the JSON result"
    )
    verify.set_defaults(func=_command_verify)

    test = sub.add_parser(
        "test",
        help="run a project test suite (developer command)",
        description="run a project test suite (developer command): "
        "the test corpus ships with the checkout, not the "
        "installed package; see --suite-path",
    )
    test.add_argument(
        "--suite", required=True, help="suite name (e.g. compile, kernel)"
    )
    test.add_argument(
        "--suite-path",
        default=None,
        help="test tree root holding <suite>/ "
        "(default: the checked-out project's tests/)",
    )
    test.add_argument(
        "--require-kernel",
        action="store_true",
        help="for --suite kernel: fail instead of exiting 0 "
        "when no kernel test executes (a missing vng runner "
        "always fails); ignored for other suites",
    )
    test.set_defaults(func=_command_test)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        sys.stderr.write(
            "mojobpf: unsupported platform %r: Linux is required; "
            "see the installation documentation for the "
            "qualified host\n" % (sys.platform,)
        )
        return EXIT_ENVIRONMENT
    try:
        return args.func(args)
    except KeyboardInterrupt:
        # Verbs with their own recovery story (build's rollback
        # report) handle interruption themselves; this backstop
        # keeps every other verb on the 130 contract instead of
        # dumping a traceback.
        sys.stderr.write(
            "mojobpf: interrupted; no partial result kept\n"
        )
        return EXIT_INTERRUPTED


if __name__ == "__main__":
    sys.exit(main())
