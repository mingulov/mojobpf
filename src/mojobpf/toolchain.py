# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Toolchain discovery and lockfile matching.

:func:`probe_toolchain` inspects the local machine for the required
build tools (``mojo``, ``llc``, ``bpftool``), records their versions
and binary hashes, and optionally matches them against a pinned
lockfile; it also observes the ambient running interpreter
(``python``) and reports it without ever matching or gating on it.
Discovery and validated support are separate states: the report
always describes what was found, while the ``supported`` verdict is
true only when every gated tool is present and matches the lockfile
(and the requested profile, if any, is registered).
:func:`admit_tools` reuses the same discovery and pin matching to
admit exactly the named build tools for one locked build.

Admission runs through ``execution-contract-v2``
(:mod:`mojobpf.execution`): every gated tool is resolved once,
hashed, and compared against its lockfile pin -- including the
launcher ``exec`` target -- before any ``--version`` probe starts,
and probes execute the captured absolute path, never a re-resolved
bare name. A substituted tool is rejected with ``MBPF102`` without
executing. The ambient interpreter is never resolved, probed, or
spawned here: the driver and the adapter transform already run as
it (``sys.executable``), so its observation is static (path,
running version, binary hash) and a lockfile ``python`` entry, if
present, is informational only.

This module never installs, downloads or modifies anything, and it never
falls back silently: a missing tool stays missing, a tool whose version
probe fails stays broken, and an unreadable or version-unknown lockfile
fails loudly instead of being partially interpreted. Lockfile entries
for tools outside the gated set are informational and are not
matched; that scoping is documented here rather than guessed per tool.

Standard library only.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from .diagnostics import (
    STAGE_TOOLCHAIN_DISCOVERY,
    STAGE_TOOLCHAIN_MATCH,
    Diagnostic,
    SEVERITY_ERROR,
    SEVERITY_NOTE,
)
from .execution import (
    FORM_EXEC_LAUNCHER,
    FORM_UNKNOWN,
    REASON_LAUNCHER_UNKNOWN,
    REASON_NOT_FOUND,
    REASON_PROBE_FAILED,
    REASON_VERSION_MISMATCH,
    STATUS_OK,
    AdmittedExecution,
    AdmissionError,
    ExecutionPins,
    ExecutionRequest,
    admit_execution,
    capture_chain,
    filter_spawn_ambient,
    follow_exec_target as _follow_exec_target,
    is_hex_digest,
    resolve_entry,
    run_admitted,
    sha256_file,
    version_line,
)
from .manifest import ProfileError, lookup_profile
from .models import is_int
from .safeio import (
    DIST_LIMIT,
    LOCK_LIMIT,
    hash_file_capped,
    read_capped,
    resolve_under_root,
)

TOOLCHAIN_SCHEMA_VERSION = 1
LOCKFILE_SCHEMA_VERSION = 1

REQUIRED_TOOLS = ("mojo", "llc", "bpftool", "python")

# Tools whose presence and lockfile pins gate verdicts: every
# required tool except the ambient interpreter. ``python`` is
# reported in ``REQUIRED_TOOLS`` order but is observed, never
# matched: check/build/doctor verdicts ignore it, so a derived
# (not literal) tuple keeps a future required tool gated by
# default instead of silently unexamined.
GATED_TOOLS = tuple(name for name in REQUIRED_TOOLS if name != "python")
# Run by the packaged adapter, not by the driver: lockfiles do not
# pin it, but no default build succeeds without it.
LOWERER_NAME = "mojobpf-lower"
LOWERER_ENV = "MOJOBPF_LOWER"
# Checks the frontend's IR for the packaged adapter. Not pinned either.
OPT_NAME = "opt"
OPT_ENV = "MOJOBPF_OPT"


def _build_tools(document: dict | None) -> tuple[str, ...]:
    """Only an explicitly local compilation lock can omit an unpinned loader."""
    if (document is not None and document.get("purpose") == "compile-only"
            and "vm" not in document and "bpftool" not in document["tools"]):
        return tuple(name for name in GATED_TOOLS if name != "bpftool")
    return GATED_TOOLS


DISCOVERY_ARGV = {
    "mojo": ("mojo", "--version"),
    "llc": ("llc", "--version"),
    "bpftool": ("bpftool", "version"),
    "python": ("python3", "--version"),
}

DISCOVERY_TIMEOUT = 30

TOOL_PRESENT = "present"
TOOL_MISSING = "missing"
TOOL_BROKEN = "broken"

LOCKFILE_MATCHED = "matched"
LOCKFILE_MISMATCHED = "mismatched"
LOCKFILE_UNREADABLE = "unreadable"
LOCKFILE_UNSUPPORTED_VERSION = "unsupported_version"
LOCKFILE_NOT_CHECKED = "not_checked"

# Qualified frontend LLVM dialect: the exact LLVM header lines the
# qualified mojo emits for the frozen frontend target, plus the flags
# reproducing them. A build compares the output of its own program with
# them. `mojobpf doctor` and `mojobpf check` compile a fixed probe source
# instead, and so does a build whose compile failed or whose functions
# have unfamiliar attributes. A frontend whose LLVM drifted is refused
# with MBPF102. This deliberately duplicates the adapter's
# HOST_* pins and the driver's FRONTEND_TARGET_FLAGS (toolchain.py
# cannot import either layer);
# test_producer_contract_matches_adapter_and_frontend fails closed on
# any drift between the three copies.
PRODUCER_CONTRACT = {
    "datalayout": (
        "target datalayout = "
        '"e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-'
        'i128:128-f80:128-n8:16:32:64-S128"'
    ),
    "triple": 'target triple = "x86_64-unknown-linux-gnu"',
    "attrs": (
        'attributes #0 = { "target-cpu"="znver4" '
        '"target-features"="+adx,+aes,+avx,+avx2,+avx512bf16,'
        "+avx512bitalg,+avx512bw,+avx512cd,+avx512dq,+avx512f,"
        "+avx512ifma,+avx512vbmi,+avx512vbmi2,+avx512vl,+avx512vnni,"
        "+avx512vpopcntdq,+bmi,+bmi2,+clflushopt,+clwb,+clzero,+crc32,"
        "+cx16,+cx8,+f16c,+fma,+fsgsbase,+fxsr,+gfni,+invpcid,+lzcnt,"
        "+mmx,+movbe,+mwaitx,+pclmul,+pku,+popcnt,+prfchw,+rdpid,"
        "+rdpru,+rdrnd,+rdseed,+sahf,+sha,+shstk,+sse,+sse2,+sse3,"
        "+sse4.1,+sse4.2,+sse4a,+ssse3,+vaes,+vpclmulqdq,+wbnoinvd,"
        '+x87,+xsave,+xsavec,+xsaveopt,+xsaves" }'
    ),
    "target_flags": (
        "--target-cpu",
        "znver4",
        "--target-features",
        "+adx,+aes,+avx,+avx2,+avx512bf16,+avx512bitalg,+avx512bw,"
        "+avx512cd,+avx512dq,+avx512f,+avx512ifma,+avx512vbmi,"
        "+avx512vbmi2,+avx512vl,+avx512vnni,+avx512vpopcntdq,+bmi,"
        "+bmi2,+clflushopt,+clwb,+clzero,+crc32,+cx16,+cx8,+f16c,"
        "+fma,+fsgsbase,+fxsr,+gfni,+invpcid,+lzcnt,+mmx,+movbe,"
        "+mwaitx,+pclmul,+pku,+popcnt,+prfchw,+rdpid,+rdpru,+rdrnd,"
        "+rdseed,+sahf,+sha,+shstk,+sse,+sse2,+sse3,+sse4.1,+sse4.2,"
        "+sse4a,+ssse3,+vaes,+vpclmulqdq,+wbnoinvd,+x87,+xsave,"
        "+xsavec,+xsaveopt,+xsaves",
    ),
}

# Canary verdicts recorded on the mojo ToolInfo.
DIALECT_MATCH = "match"
DIALECT_SKIP = "skip"
DIALECT_MISMATCH = "mismatch"

CANARY_SOURCE_FILENAME = "dialect_probe.mojo"
CANARY_SOURCE = "def main():\n    pass\n"
CANARY_OUTPUT_FILENAME = "dialect_probe.ll"
CANARY_MAX_OUTPUT_BYTES = 262144
CANARY_EXCERPT_LIMIT = 300
# Short on purpose: an unresponsive frontend must not stall
# discovery. A build passes its own limit instead.
CANARY_TIMEOUT = 5
CANARY_HEADER_PREFIXES = (
    ("datalayout", "target datalayout = "),
    ("triple", "target triple = "),
    ("attrs", "attributes #0 = "),
)


@dataclass(frozen=True)
class ToolchainConfig:
    """Inputs for :func:`probe_toolchain`.

    ``lockfile_path`` points at a pinned toolchain lockfile; when it is
    ``None`` the report carries discovery only and the lockfile state is
    ``"not_checked"``. ``profile_id`` optionally requests a
    target-profile membership check. ``search_paths`` are prepended to
    ``PATH`` during discovery (used by tests to plant fixture tools);
    the process environment is never modified.
    """

    schema_version: int = TOOLCHAIN_SCHEMA_VERSION
    lockfile_path: str | None = None
    profile_id: str | None = None
    search_paths: tuple[str, ...] = ()
    for_build: bool = False  # check may accept a local compile-only lock; doctor never does

    def __post_init__(self) -> None:
        if not is_int(self.schema_version) or (
            self.schema_version != TOOLCHAIN_SCHEMA_VERSION
        ):
            raise ValueError(
                "unsupported ToolchainConfig schema_version %r; "
                "this driver reads version %d"
                % (self.schema_version, TOOLCHAIN_SCHEMA_VERSION)
            )
        object.__setattr__(self, "search_paths", tuple(self.search_paths))


@dataclass(frozen=True)
class ToolInfo:
    """Discovery record for one required tool.

    ``status`` is ``"present"``, ``"missing"`` or ``"broken"``. Present
    tools carry the resolved ``path``, the ``version`` line and
    the ``sha256`` of the resolved entry. When the entry is a launcher
    script whose ``exec`` chain resolves statically,
    ``exec_path``/``exec_sha256`` record the actually-executed image;
    both are None when the entry is itself the executed image or when
    the chain does not resolve (unreadable, ambiguous, dangling or
    over the depth bound). Lockfile pins match the entry ``sha256``
    and, for launchers, the ``exec_sha256``. A tool rejected against
    its pin before probing carries ``version=None``: the probe never
    ran, so there is no version to report. ``execution`` holds the
    ``execution-contract-v2`` admission when the tool was fully
    admitted (present and pin-matched), else None. ``dialect`` is
    the frontend-dialect canary verdict for mojo (``"match"``,
    ``"skip"`` or ``"mismatch"``), else None when the canary never
    ran there. The ``python`` record instead observes the ambient
    interpreter: ``path`` is the executable, ``version`` its
    running version, ``sha256`` its binary hash, and
    ``execution`` is always None.
    """

    name: str
    status: str
    path: str | None = None
    version: str | None = None
    sha256: str | None = None
    exec_path: str | None = None
    exec_sha256: str | None = None
    execution: AdmittedExecution | None = None
    dialect: str | None = None


@dataclass(frozen=True)
class ToolchainReport:
    """Versioned result of :func:`probe_toolchain`.

    ``tools`` holds discovery in ``REQUIRED_TOOLS`` order.
    ``lockfile_status`` is one of ``"matched"``, ``"mismatched"``,
    ``"unreadable"``, ``"unsupported_version"`` or ``"not_checked"``.
    ``profile_supported`` is true when a requested profile is
    registered. ``supported`` is the validated-support verdict: true
    only when the lockfile matched, every gated tool is present, and
    a requested profile is registered; the ambient ``python``
    observation is reported but never gates. ``diagnostics`` holds
    every finding in deterministic order.
    """

    schema_version: int
    tools: tuple[ToolInfo, ...]
    lockfile_path: str | None
    lockfile_status: str
    profile_id: str | None
    profile_supported: bool
    supported: bool
    diagnostics: tuple[Diagnostic, ...]


def _excerpt_canary_line(line: str) -> str:
    if len(line) > CANARY_EXCERPT_LIMIT:
        return line[:CANARY_EXCERPT_LIMIT] + "...[truncated]"
    return line


def _dialect_mismatch(
    key: str,
    line: str,
    mojo_version: str,
    llc_version: str,
    lockfile_path: str,
) -> Diagnostic:
    return Diagnostic(
        code="MBPF102",
        stage=STAGE_TOOLCHAIN_MATCH,
        severity=SEVERITY_ERROR,
        explanation=(
            "frontend LLVM dialect mismatch: mojo %r emitted %s %r, "
            "qualified dialect requires %r (backend llc %r consumes "
            "only the qualified dialect)"
            % (
                mojo_version,
                key,
                _excerpt_canary_line(line),
                _excerpt_canary_line(PRODUCER_CONTRACT[key]),
                llc_version,
            )
        ),
        location=lockfile_path,
        remedy="reinstall the qualified mojo build; the admitted "
        "binary emits an LLVM dialect outside the qualified contract",
    )


def frontend_dialect_problem(
    text: str, mojo_version: str, llc_version: str, lockfile_path: str
) -> Diagnostic | None:
    """Compare the header of a compiled program with the contract.

    Every layout and triple line must be the qualified one, and every
    attribute group that names a CPU must name the qualified CPU and
    features. :func:`has_unfamiliar_attributes` finds the groups that
    differ in another way. A header line that is missing is left to the
    lowering.
    """
    target = PRODUCER_CONTRACT["attrs"].partition("{ ")[2].rpartition(" }")[0]
    for line in text.splitlines():
        if line.startswith("target datalayout"):
            key, same = "datalayout", line == PRODUCER_CONTRACT["datalayout"]
        elif line.startswith("target triple"):
            key, same = "triple", line == PRODUCER_CONTRACT["triple"]
        elif line.startswith("attributes #"):
            key, same = "attrs", '"target-' not in line or target in line
        else:
            continue
        if not same:
            return _dialect_mismatch(
                key, line, mojo_version, llc_version, lockfile_path
            )
    return None


def has_unfamiliar_attributes(text: str) -> bool:
    """Whether a function of the program has attributes beyond the contract.

    Mojo gives each function the qualified group, with ``noinline`` in
    front when the program asks for it, which it does not do for all of
    them. Anything else comes either from the program or from a Mojo
    that drifted; only the fixed probe can tell. Functions that are only
    declared, such as LLVM's own, do not count.
    """
    qualified = PRODUCER_CONTRACT["attrs"].partition("{ ")[2]
    plain, noinline, used = set(), set(), set()
    for line in text.splitlines():
        if line.startswith("attributes #"):
            name, _, body = line[len("attributes "):].partition(" = { ")
            if body == qualified:
                plain.add(name)
            elif body == "noinline " + qualified:
                noinline.add(name)
        elif line.startswith("define "):
            used.update(re.findall(r"#\d+", re.sub(r'"[^"]*"', "", line)))
    familiar = used <= plain | noinline and used & plain
    return bool(used and not familiar)


def check_frontend_dialect(
    mojo_execution: AdmittedExecution,
    mojo_version: str,
    llc_version: str,
    lockfile_path: str,
    timeout: float | None = None,
) -> tuple[str, Diagnostic | None]:
    """Compile the dialect probe; compare its headers to the contract.

    Runs the admitted mojo over a fixed SDK-free probe source with
    the qualified frontend flags and requires the emitted LLVM
    header lines to equal PRODUCER_CONTRACT byte-for-byte. Returns
    ``(DIALECT_MATCH, None)`` when they do and ``(DIALECT_MISMATCH,
    diagnostic)`` naming both tool versions when a present header
    differs. Anything inconclusive -- failed, timed-out or
    spawn-refused emit, missing or oversized output, undecodable
    bytes, no header lines at all -- returns ``(DIALECT_SKIP,
    None)``: the audit and the backend still gate the real build,
    so the canary abstains instead of failing closed spuriously.
    A present-but-differing header is firm drift evidence and
    never skips. Skipped work leaves no residue (private tmpdir,
    removed). The canary is best-effort end to end: any spawn or
    filesystem failure, including unexpected mock breakage around
    the pipe capture, skips instead of failing admission for a
    verdict it could not reach.
    """
    try:
        workdir = tempfile.mkdtemp(prefix="mojobpf-dialect-")
    except OSError:
        return (DIALECT_SKIP, None)
    try:
        src_path = os.path.join(workdir, CANARY_SOURCE_FILENAME)
        out_path = os.path.join(workdir, CANARY_OUTPUT_FILENAME)
        try:
            with open(src_path, "w", encoding="utf-8") as handle:
                handle.write(CANARY_SOURCE)
        except OSError:
            return (DIALECT_SKIP, None)
        try:
            record = run_admitted(
                mojo_execution,
                (
                    "build",
                    "--emit",
                    "llvm",
                    *PRODUCER_CONTRACT["target_flags"],
                    "-o",
                    out_path,
                    src_path,
                ),
                cwd=workdir,
                timeout=timeout or CANARY_TIMEOUT,
                stage=STAGE_TOOLCHAIN_MATCH,
            )
        except Exception:
            return (DIALECT_SKIP, None)
        if record.status != STATUS_OK or record.exit_code != 0:
            return (DIALECT_SKIP, None)
        try:
            if os.path.getsize(out_path) > CANARY_MAX_OUTPUT_BYTES:
                return (DIALECT_SKIP, None)
            with open(out_path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            return (DIALECT_SKIP, None)
        found: dict[str, str] = {}
        for line in text.splitlines():
            for key, prefix in CANARY_HEADER_PREFIXES:
                if key not in found and line.startswith(prefix):
                    found[key] = line
        if not found:
            return (DIALECT_SKIP, None)
        for key in ("datalayout", "triple", "attrs"):
            if key in found and found[key] != PRODUCER_CONTRACT[key]:
                return (
                    DIALECT_MISMATCH,
                    _dialect_mismatch(
                        key,
                        found[key],
                        mojo_version,
                        llc_version,
                        lockfile_path,
                    ),
                )
        if len(found) != len(CANARY_HEADER_PREFIXES):
            return (DIALECT_SKIP, None)
        return (DIALECT_MATCH, None)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# Bound for hashing the running interpreter binary: real
# interpreters are megabytes, so anything larger is refused as
# broken rather than hashed unbounded.
_INTERPRETER_HASH_LIMIT = 1 << 30


def _observe_ambient_python() -> ToolInfo:
    """Report the running interpreter without resolving or probing.

    The driver and the adapter transform execute as
    ``sys.executable`` (never as a PATH-resolved ``python3``), so
    that binary is the only python identity builds can depend on.
    The observation is static -- real path, running version,
    binary hash -- emits no diagnostics, and never gates: callers
    exclude it from match/support verdicts. The version always
    reports (it comes from the running interpreter itself, not
    from a probe), so an observed python never carries the
    ``version=None`` of a pre-probe rejection.
    """
    version = platform.python_version()
    executable = sys.executable
    if not executable:
        return ToolInfo(
            name="python", status=TOOL_MISSING, version=version
        )
    path = os.path.realpath(executable)
    try:
        digest = hash_file_capped(
            path, limit=_INTERPRETER_HASH_LIMIT, kind="interpreter"
        ).hexdigest()
    except OSError:
        return ToolInfo(
            name="python",
            status=TOOL_BROKEN,
            path=path,
            version=version,
        )
    return ToolInfo(
        name="python",
        status=TOOL_PRESENT,
        path=path,
        version=version,
        sha256=digest,
    )


def probe_toolchain(config: ToolchainConfig) -> ToolchainReport:
    """Discover tools and match them against the lockfile.

    Never raises for environment findings: missing or broken tools,
    lockfile problems and unknown profiles are reported as diagnostics
    with deterministic codes and reflected in ``supported``:

    * ``MBPF101``: unsupported target profile.
    * ``MBPF102``: tool does not match the lockfile pin.
    * ``MBPF103``: gated tool missing or broken.
    * ``MBPF104``: lockfile unreadable or of unsupported version.
    * ``MBPF105``: validation skipped, no lockfile supplied (note).

    The ambient ``python`` observation never emits diagnostics;
    every code above concerns gated tools only. When a readable
    lockfile is supplied, each gated tool's static pin check
    (entry hash, launcher ``exec`` hash, launcher form) runs
    before its version probe, and a rejected tool is never
    executed. Without a lockfile the probe is purely
    observational. A supplied lockfile that cannot be loaded
    (missing file, invalid JSON, unsupported schema) fails
    closed: every gated tool is still resolved and hashed
    statically, but no version probe runs (``version`` stays
    ``None``), so invalid input never falls back to unpinned
    discovery; the python observation still reports its running
    version. A lockfile carrying a ``distribution`` record also
    has that closure binding enforced: a missing file, a
    placeholder digest or a byte mismatch fails the match
    (``MBPF102``) -- and then no tool is probed at all, so a
    failed distribution binding allows zero probes.
    """
    if not isinstance(config, ToolchainConfig):
        raise ValueError("probe_toolchain requires a ToolchainConfig")
    discovery_diagnostics: list[Diagnostic] = []
    lock_diagnostics: list[Diagnostic] = []
    match_diagnostics: list[Diagnostic] = []
    lockfile_status = LOCKFILE_NOT_CHECKED
    tools_table: dict | None = None
    document: dict | None = None
    trust_root = ""
    if config.lockfile_path is None:
        lock_diagnostics.append(
            Diagnostic(
                code="MBPF105",
                stage=STAGE_TOOLCHAIN_MATCH,
                severity=SEVERITY_NOTE,
                explanation="no lockfile supplied; "
                "reporting discovery without validation",
                remedy="pass a lockfile_path to validate the toolchain",
            )
        )
    else:
        document, lockfile_status, lock_diags = load_toolchain_lock(
            config.lockfile_path, entire_document=True
        )
        tools_table = document["tools"] if document is not None else None
        lock_diagnostics.extend(lock_diags)
        if tools_table is not None:
            trust_root = "lock:%s" % (config.lockfile_path,)
    dist_ok = True
    if tools_table is not None and config.lockfile_path is not None:
        dist_diag = check_toolchain_distribution(config.lockfile_path)
        if dist_diag is not None:
            lock_diagnostics.append(dist_diag)
            dist_ok = False
    examined: list[ToolInfo] = []
    matched = tools_table is not None
    # A supplied-but-unloadable lockfile fails closed: the tools
    # are resolved and hashed statically below, but the
    # observational probe path is unreachable (see _examine_tool),
    # so invalid input never falls back to unpinned discovery.
    lock_invalid = (
        config.lockfile_path is not None and tools_table is None
    )
    gated = _build_tools(document) if config.for_build else GATED_TOOLS
    for name in REQUIRED_TOOLS:
        if name != "python" and name not in gated:
            continue
        if name == "python":
            # Observed, never matched: the ambient interpreter is
            # reported in order but contributes neither to the
            # lockfile verdict nor to any diagnostic.
            examined.append(_observe_ambient_python())
            continue
        entry = tools_table.get(name) if tools_table is not None else None
        tool, tool_matched = _examine_tool(
            name,
            config.search_paths,
            entry,
            tools_table is not None,
            config.lockfile_path,
            trust_root,
            discovery_diagnostics,
            match_diagnostics,
            probes_allowed=dist_ok,
            lock_invalid=lock_invalid,
        )
        examined.append(tool)
        matched = matched and tool_matched
    if tools_table is not None and matched:
        mojo_index = next(
            (
                index
                for index, tool in enumerate(examined)
                if tool.name == "mojo"
            ),
            None,
        )
        llc_tool = next(
            (tool for tool in examined if tool.name == "llc"), None
        )
        mojo_tool = (
            examined[mojo_index] if mojo_index is not None else None
        )
        if (
            mojo_tool is not None
            and mojo_tool.execution is not None
            and mojo_tool.version is not None
            and llc_tool is not None
            and llc_tool.status == TOOL_PRESENT
            and llc_tool.version is not None
        ):
            verdict, canary = check_frontend_dialect(
                mojo_tool.execution,
                mojo_tool.version,
                llc_tool.version,
                config.lockfile_path,
            )
            examined[mojo_index] = replace(mojo_tool, dialect=verdict)
            if canary is not None:
                match_diagnostics.append(canary)
                matched = False
    tools = tuple(examined)
    if tools_table is not None:
        lockfile_status = (
            LOCKFILE_MATCHED
            if (matched and dist_ok)
            else LOCKFILE_MISMATCHED
        )
    diagnostics = (
        discovery_diagnostics + lock_diagnostics + match_diagnostics
    )

    profile_supported = False
    if config.profile_id is not None:
        try:
            lookup_profile(config.profile_id)
        except ProfileError as exc:
            diagnostic = exc.diagnostic
            diagnostics.append(
                Diagnostic(
                    code=diagnostic.code,
                    stage=diagnostic.stage,
                    severity=diagnostic.severity,
                    explanation=diagnostic.explanation,
                    location="profile_id",
                    remedy=diagnostic.remedy,
                )
            )
        else:
            profile_supported = True

    supported = (
        lockfile_status == LOCKFILE_MATCHED
        and all(
            tool.status == TOOL_PRESENT
            for tool in tools
            if tool.name in GATED_TOOLS
        )
        and (config.profile_id is None or profile_supported)
    )
    return ToolchainReport(
        schema_version=TOOLCHAIN_SCHEMA_VERSION,
        tools=tools,
        lockfile_path=config.lockfile_path,
        lockfile_status=lockfile_status,
        profile_id=config.profile_id,
        profile_supported=profile_supported,
        supported=supported,
        diagnostics=tuple(diagnostics),
    )


def _is_executable_file(path: str | None) -> bool:
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def _probe_output(argv: list[str], env: dict[str, str]) -> str | None:
    """Return what a probe printed, or None when it failed."""
    try:
        done = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
            timeout=DISCOVERY_TIMEOUT,
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _lowering_tool(name: str, path: str, env: dict[str, str]) -> ToolInfo:
    """Record one usable tool of the lowering with version and hash."""
    path = os.path.abspath(path)
    output = _probe_output([path, "--version"], env) or ""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    try:
        digest = sha256_file(path)
    except OSError:
        # A binary may be executable but not readable.
        digest = None
    return ToolInfo(
        name=name,
        status=TOOL_PRESENT,
        path=path,
        # The first line of LLVM tools only names the project.
        version=next(
            (line for line in lines if "LLVM version " in line),
            lines[0] if lines else None,
        ),
        sha256=digest,
    )


# What mojobpf-lower --version says when it fits this package.
LOWERER_INTERFACE = "MojoBPF lowering interface 2"


def find_lowerer(
    env: Mapping[str, str] | None = None,
) -> tuple[ToolInfo, Diagnostic | None]:
    """Find the lowering binary that a default build runs.

    Same rule as the packaged adapter, which cannot import this
    package: ``MOJOBPF_LOWER`` wins when set, with no fallback;
    otherwise ``mojobpf-lower`` is looked up on ``PATH``. ``env`` is
    the environment the adapter gets, by default this process's.
    """
    child = filter_spawn_ambient(os.environ if env is None else env)
    override = child.get(LOWERER_ENV)
    path = override or shutil.which(LOWERER_NAME, path=child.get("PATH"))
    if _is_executable_file(path):
        tool = _lowering_tool(LOWERER_NAME, path, child)
        said = _probe_output([tool.path, "--version"], child) or ""
        if tool.version is not None and LOWERER_INTERFACE not in (
            line.strip() for line in said.splitlines()
        ):
            return tool, Diagnostic(
                code="MBPF103",
                stage=STAGE_TOOLCHAIN_DISCOVERY,
                severity=SEVERITY_ERROR,
                explanation="%s belongs to another version of MojoBPF"
                % tool.path,
                location="tool:%s" % tool.name,
                remedy="build mojobpf-lower again from the source of this "
                "version (compiler/CMakeLists.txt) and set %s"
                % LOWERER_ENV,
            )
    else:
        tool = ToolInfo(
            name=LOWERER_NAME,
            status=TOOL_BROKEN if override else TOOL_MISSING,
        )
    return tool, _lowering_tool_problem(
        tool, LOWERER_ENV, override,
        "%s is not on PATH" % LOWERER_NAME,
        "build the lowering (compiler/CMakeLists.txt) and set %s"
        % LOWERER_ENV,
    )


def _lowering_tool_problem(
    tool: ToolInfo, variable: str, override: str | None, missing: str,
    remedy: str,
) -> Diagnostic | None:
    """Say why a default build fails with this tool, if it does."""
    if tool.status == TOOL_PRESENT:
        if tool.version is not None:
            return None
        explanation = "%s did not run or did not report a version" % tool.path
    elif override:
        explanation = "%s names an unusable %s: %r" % (
            variable, tool.name, override,
        )
    else:
        explanation = "%s and %s is unset" % (missing, variable)
    return Diagnostic(
        code="MBPF103",
        stage=STAGE_TOOLCHAIN_DISCOVERY,
        severity=SEVERITY_ERROR,
        explanation=explanation,
        location="tool:%s" % tool.name,
        remedy=remedy,
    )


def find_opt(env: Mapping[str, str] | None = None) -> ToolInfo:
    """Find the ``opt`` that a default build checks the IR with.

    Same rule as the packaged adapter: ``MOJOBPF_OPT`` wins when set,
    with no fallback; otherwise it is the ``opt`` in the directory
    that ``MOJOBPF_LLVM_CONFIG``, or ``llvm-config`` on ``PATH``,
    prints for ``--bindir``.
    """
    child = filter_spawn_ambient(os.environ if env is None else env)
    path = override = child.get(OPT_ENV)
    if not override:
        config = child.get("MOJOBPF_LLVM_CONFIG") or shutil.which(
            "llvm-config", path=child.get("PATH")
        )
        bindir = (
            _probe_output([config, "--bindir"], child) if config else None
        )
        if bindir and bindir.strip():
            path = os.path.join(bindir.strip().splitlines()[0], OPT_NAME)
    if _is_executable_file(path):
        return _lowering_tool(OPT_NAME, path, child)
    return ToolInfo(
        name=OPT_NAME, status=TOOL_BROKEN if override else TOOL_MISSING
    )


def opt_problem(
    opt: ToolInfo, env: Mapping[str, str] | None = None
) -> Diagnostic | None:
    """Say why a default build fails with what :func:`find_opt` found."""
    child = filter_spawn_ambient(os.environ if env is None else env)
    config = child.get("MOJOBPF_LLVM_CONFIG") or shutil.which(
        "llvm-config", path=child.get("PATH")
    )
    return _lowering_tool_problem(
        opt, OPT_ENV, child.get(OPT_ENV),
        "%s --bindir names no directory with an opt" % config if config
        else "llvm-config is not on PATH",
        "install LLVM so that its llvm-config is on PATH, or set %s "
        "to the path of opt" % OPT_ENV,
    )


def local_lock_document(
    report: ToolchainReport, adapter_path: str, siblings: tuple[str, ...]
) -> dict:
    """Lockfile pinning the reported tools and one adapter service.

    ``siblings`` are the modules and data the service loads. The
    lock records what this machine has, so it is never evidence that
    those tools were reviewed. Every gated tool in ``report`` must be
    present.
    """
    directory = os.path.dirname(adapter_path)
    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "status": "bootstrap",
        "generated_by": "mojobpf lock (local PATH and packaged adapter)",
        "license": "Apache-2.0 WITH LLVM-exception",
        "tools": {
            tool.name: {
                "version": tool.version,
                "sha256": tool.sha256,
                "exec_sha256": tool.exec_sha256,
            }
            for tool in report.tools
            if tool.name in GATED_TOOLS
        },
        "adapter": {
            "service_sha256": sha256_file(adapter_path),
            "siblings": {
                name: sha256_file(os.path.join(directory, name))
                for name in siblings
            },
        },
    }


def _missing_tool(
    name: str, diagnostics: list[Diagnostic]
) -> ToolInfo:
    diagnostics.append(
        Diagnostic(
            code="MBPF103",
            stage=STAGE_TOOLCHAIN_DISCOVERY,
            severity=SEVERITY_ERROR,
            explanation="required tool not found on PATH: %s" % name,
            location="tool:%s" % name,
            remedy="install %s or fix PATH; "
            "no substitute tool is used" % DISCOVERY_ARGV[name][0],
        )
    )
    return ToolInfo(name=name, status=TOOL_MISSING)


def _broken_tool(
    name: str,
    path: str | None,
    explanation: str,
    diagnostics: list[Diagnostic],
) -> ToolInfo:
    diagnostics.append(
        Diagnostic(
            code="MBPF103",
            stage=STAGE_TOOLCHAIN_DISCOVERY,
            severity=SEVERITY_ERROR,
            explanation=explanation,
            location="tool:%s" % name,
            remedy="check the installation of %s" % name,
        )
    )
    return ToolInfo(name=name, status=TOOL_BROKEN, path=path)


def _observational_probe(
    name: str, entry_abspath: str, search_paths: tuple[str, ...]
) -> tuple[str | None, str | None]:
    """Probe an unadmitted entry observationally (no lockfile).

    Used only when no lockfile was supplied at all: discovery
    without a trust root reports what executes at the resolved
    absolute path. Returns ``(version, failure)`` with exactly one
    set. Callers with a lockfile never reach this: a loaded
    lockfile rejects before any probe, and a supplied-but-invalid
    lockfile fails closed without probing.
    """
    current = os.environ.get("PATH", "")
    extra = os.pathsep.join(search_paths)
    if extra and current:
        search_path = extra + os.pathsep + current
    else:
        search_path = extra or current
    child_env = filter_spawn_ambient(os.environ)
    child_env["PATH"] = search_path
    try:
        completed = subprocess.run(
            [entry_abspath, *DISCOVERY_ARGV[name][1:]],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=DISCOVERY_TIMEOUT,
            env=child_env,
        )
    except UnicodeDecodeError as exc:
        return None, (
            "tool version probe printed undecodable output for %s: %s"
            % (name, exc)
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "tool version probe failed for %s: %s" % (name, exc)
    if completed.returncode != 0:
        return None, "tool version probe exited %d for %s" % (
            completed.returncode,
            name,
        )
    version = version_line(completed.stdout, completed.stderr)
    if version is None:
        return None, "tool version probe printed nothing for %s" % name
    return version, None


def _examine_tool(
    name: str,
    search_paths: tuple[str, ...],
    lock_entry,
    lock_loaded: bool,
    lockfile_path: str | None,
    trust_root: str,
    discovery_diagnostics: list[Diagnostic],
    match_diagnostics: list[Diagnostic],
    *,
    probes_allowed: bool,
    lock_invalid: bool = False,
) -> tuple[ToolInfo, bool]:
    """Resolve, capture and optionally admit one tool.

    Returns the :class:`ToolInfo` and whether it matched its pin
    (always False when no lockfile was loaded). Without a
    supplied lockfile the probe is purely observational; with
    one, the static pin check precedes the probe and a rejected
    tool never executes. When ``probes_allowed`` is false (the
    lockfile's distribution binding failed) or ``lock_invalid``
    is true (a lockfile was supplied but could not be loaded)
    the tool is resolved and captured statically but never
    probed, carrying ``version=None`` like any pre-probe
    rejection. The observational path is reachable only when no
    lockfile was supplied at all.
    """
    try:
        entry_path = resolve_entry(
            ExecutionRequest(
                name=name,
                argv0=DISCOVERY_ARGV[name][0],
                search_paths=tuple(search_paths),
            )
        )
    except AdmissionError:
        return _missing_tool(name, discovery_diagnostics), False
    try:
        captured = capture_chain(entry_path)
    except AdmissionError as exc:
        return (
            _broken_tool(
                name,
                entry_path,
                "cannot hash tool binary %s: %s" % (entry_path, exc.detail),
                discovery_diagnostics,
            ),
            False,
        )
    if captured.form == FORM_EXEC_LAUNCHER:
        entry_identity = captured.hops[0]
        exec_path: str | None = captured.image.realpath
        exec_digest: str | None = captured.image.sha256
    else:
        entry_identity = captured.image
        exec_path = None
        exec_digest = None
    observed = ToolInfo(
        name=name,
        status=TOOL_PRESENT,
        path=entry_path,
        version=None,
        sha256=entry_identity.sha256,
        exec_path=exec_path,
        exec_sha256=exec_digest,
    )
    if not lock_loaded:
        if lock_invalid:
            # A lockfile was supplied but could not be loaded
            # (already diagnosed as MBPF104 by the caller): the
            # tool keeps its static capture with version=None and
            # is never probed, so invalid input never falls back
            # to unpinned discovery.
            return observed, False
        return _examine_observational(
            name,
            search_paths,
            captured,
            observed,
            entry_path,
            discovery_diagnostics,
        )
    return _examine_against_pin(
        name,
        search_paths,
        captured,
        observed,
        entry_path,
        lock_entry,
        lockfile_path or "",
        trust_root,
        discovery_diagnostics,
        match_diagnostics,
        probes_allowed=probes_allowed,
    )


def _examine_observational(
    name: str,
    search_paths: tuple[str, ...],
    captured,
    observed: ToolInfo,
    entry_path: str,
    discovery_diagnostics: list[Diagnostic],
) -> tuple[ToolInfo, bool]:
    """Probe without pins; report whatever the entry does."""
    if captured.form == FORM_UNKNOWN:
        # No trust root constrains this probe, so observation
        # still runs the entry (as before); admission paths
        # reject unknown forms without executing.
        observed = ToolInfo(
            name=observed.name,
            status=observed.status,
            path=observed.path,
            version=None,
            sha256=observed.sha256,
            exec_path=None,
            exec_sha256=None,
        )
    version, failure = _observational_probe(name, entry_path, search_paths)
    if failure is not None:
        return (
            _broken_tool(name, entry_path, failure, discovery_diagnostics),
            False,
        )
    return (
        ToolInfo(
            name=observed.name,
            status=TOOL_PRESENT,
            path=observed.path,
            version=version,
            sha256=observed.sha256,
            exec_path=observed.exec_path,
            exec_sha256=observed.exec_sha256,
        ),
        False,
    )


def _pin_mismatch(
    name: str,
    lockfile_path: str,
    explanation: str,
    match_diagnostics: list[Diagnostic],
) -> None:
    match_diagnostics.append(
        Diagnostic(
            code="MBPF102",
            stage=STAGE_TOOLCHAIN_MATCH,
            severity=SEVERITY_ERROR,
            explanation=explanation,
            location="%s: tools.%s" % (lockfile_path, name),
            remedy="install the pinned %s or re-pin the lockfile "
            "deliberately" % name,
        )
    )


def _examine_against_pin(
    name: str,
    search_paths: tuple[str, ...],
    captured,
    observed: ToolInfo,
    entry_path: str,
    lock_entry,
    lockfile_path: str,
    trust_root: str,
    discovery_diagnostics: list[Diagnostic],
    match_diagnostics: list[Diagnostic],
    *,
    probes_allowed: bool,
) -> tuple[ToolInfo, bool]:
    """Admit against the lockfile pin; reject before probing."""
    if not probes_allowed:
        # The lockfile's distribution binding already failed
        # (diagnosed by the caller): the tool keeps its static
        # capture with version=None and is never probed, so a
        # failed distribution allows zero probes.
        return observed, False
    if not isinstance(lock_entry, dict):
        _pin_mismatch(
            name,
            lockfile_path,
            "tool %r has no pin in the lockfile" % name,
            match_diagnostics,
        )
        return observed, False
    pinned_version = lock_entry.get("version")
    pinned_sha = lock_entry.get("sha256")
    if not isinstance(pinned_version, str) or not isinstance(
        pinned_sha, str
    ):
        match_diagnostics.append(
            Diagnostic(
                code="MBPF104",
                stage=STAGE_TOOLCHAIN_MATCH,
                severity=SEVERITY_ERROR,
                explanation="lockfile pin for %r lacks a string "
                "version/sha256 pair" % name,
                location="%s: tools.%s" % (lockfile_path, name),
                remedy="restore a valid lockfile entry for %s" % name,
            )
        )
        return observed, False
    if captured.form == FORM_UNKNOWN:
        _pin_mismatch(
            name,
            lockfile_path,
            "tool %r is not a supported executable form (%s); "
            "unknown launchers are rejected, never guessed"
            % (name, captured.note),
            match_diagnostics,
        )
        return observed, False
    pins = _pins_from_entry(lock_entry)
    try:
        admitted = admit_execution(
            ExecutionRequest(
                name=name,
                argv0=entry_path,
                search_paths=tuple(search_paths),
                allow_path_lookup=False,
                version_argv=DISCOVERY_ARGV[name][1:],
                probe_version=True,
                trust_root=trust_root,
            ),
            pins,
            probe_timeout=DISCOVERY_TIMEOUT,
            captured=captured,
        )
    except AdmissionError as exc:
        if exc.reason in (REASON_NOT_FOUND, REASON_PROBE_FAILED):
            return (
                _broken_tool(
                    name,
                    entry_path,
                    "tool version probe failed for %s: %s"
                    % (name, exc.detail),
                    discovery_diagnostics,
                ),
                False,
            )
        if exc.reason == REASON_LAUNCHER_UNKNOWN:
            detail = "tool %r is not a supported executable form (%s)" % (
                name,
                exc.detail,
            )
        elif exc.reason == REASON_VERSION_MISMATCH:
            detail = (
                "tool %r does not match the lockfile pin "
                "(found version %r)" % (name, exc.observed)
            )
        else:
            detail = "tool %r does not match the lockfile pin (%s)" % (
                name,
                exc.detail,
            )
        _pin_mismatch(name, lockfile_path, detail, match_diagnostics)
        return observed, False
    except UnicodeDecodeError as exc:
        return (
            _broken_tool(
                name,
                entry_path,
                "tool version probe printed undecodable output for %s: %s"
                % (name, exc),
                discovery_diagnostics,
            ),
            False,
        )
    return (
        ToolInfo(
            name=name,
            status=TOOL_PRESENT,
            path=entry_path,
            version=admitted.version,
            sha256=observed.sha256,
            exec_path=observed.exec_path,
            exec_sha256=observed.exec_sha256,
            execution=admitted,
        ),
        True,
    )


def _pins_from_entry(lock_entry: dict) -> ExecutionPins:
    """Build admission pins from one lockfile tool entry."""
    return ExecutionPins(
        version=lock_entry.get("version"),
        entry_sha256=lock_entry.get("sha256"),
        exec_sha256=lock_entry.get("exec_sha256"),
        exec_pin_present="exec_sha256" in lock_entry,
        interpreter_sha256=lock_entry.get("interpreter_sha256"),
        interpreter_pin_present="interpreter_sha256" in lock_entry,
    )


def load_toolchain_lock(
    lockfile_path: str, *, entire_document: bool = False,
) -> tuple[dict | None, str, tuple[Diagnostic, ...]]:
    """Load a toolchain lockfile's tools table (no probing).

    Returns ``(tools_table_or_None, status, diagnostics)`` where
    ``status`` is ``LOCKFILE_MATCHED``-neutral: ``LOCKFILE_UNREADABLE``
    or ``LOCKFILE_UNSUPPORTED_VERSION`` on load failure, else
    ``LOCKFILE_MATCHED`` as a neutral "loaded" marker (callers
    compute the real match verdict per tool). Lockfile entries for
    tools outside the gated set stay informational. Requesting the entire
    document binds the purpose and the tool pins to the same capped read.
    """
    diagnostics: list[Diagnostic] = []
    try:
        raw = read_capped(
            lockfile_path, limit=LOCK_LIMIT, kind="lockfile"
        ).decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        diagnostics.append(
            Diagnostic(
                code="MBPF104",
                stage=STAGE_TOOLCHAIN_MATCH,
                severity=SEVERITY_ERROR,
                explanation="cannot read lockfile: %s" % exc,
                location=lockfile_path,
                remedy="check the lockfile path and file permissions",
            )
        )
        return None, LOCKFILE_UNREADABLE, tuple(diagnostics)
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        diagnostics.append(
            Diagnostic(
                code="MBPF104",
                stage=STAGE_TOOLCHAIN_MATCH,
                severity=SEVERITY_ERROR,
                explanation="lockfile is not valid JSON: %s" % exc,
                location=lockfile_path,
                remedy="restore a valid lockfile",
            )
        )
        return None, LOCKFILE_UNREADABLE, tuple(diagnostics)
    version = data.get("schema_version") if isinstance(data, dict) else None
    if not is_int(version) or version != LOCKFILE_SCHEMA_VERSION:
        diagnostics.append(
            Diagnostic(
                code="MBPF104",
                stage=STAGE_TOOLCHAIN_MATCH,
                severity=SEVERITY_ERROR,
                explanation="unsupported lockfile schema_version; "
                "this driver reads version %d" % LOCKFILE_SCHEMA_VERSION,
                location=lockfile_path,
                remedy="use a lockfile with schema_version %d"
                % LOCKFILE_SCHEMA_VERSION,
            )
        )
        return None, LOCKFILE_UNSUPPORTED_VERSION, tuple(diagnostics)
    entries = data.get("tools")
    if not isinstance(entries, dict):
        diagnostics.append(
            Diagnostic(
                code="MBPF104",
                stage=STAGE_TOOLCHAIN_MATCH,
                severity=SEVERITY_ERROR,
                explanation="lockfile has no tools table",
                location=lockfile_path,
                remedy="restore a valid lockfile",
            )
        )
        return None, LOCKFILE_UNREADABLE, tuple(diagnostics)
    return data if entire_document else entries, LOCKFILE_MATCHED, tuple(diagnostics)


def load_toolchain_document(lockfile_path: str) -> dict | None:
    """Return the parsed lockfile document, or None when unreadable.

    Used for the lock's non-tool trust records (such as the
    adapter pins); tool admission itself goes through
    :func:`load_toolchain_lock` plus per-tool examination.
    """
    try:
        raw = read_capped(
            lockfile_path, limit=LOCK_LIMIT, kind="lockfile"
        ).decode("utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    if not is_int(data.get("schema_version")) or (
        data["schema_version"] != LOCKFILE_SCHEMA_VERSION
    ):
        return None
    return data


def check_toolchain_distribution(
    lockfile_path: str,
) -> Diagnostic | None:
    """Enforce the lockfile's distribution closure binding (no spawn).

    The ``distribution`` record binds the native dynamic closure
    (loader, libc, linked libraries) and the toolchain install
    that per-file executable hashes cannot capture. A lockfile
    without the record (test/legacy locks) enforces nothing; a
    present record is verified, never trusted descriptively:
    ``file`` (a beside-the-lock relative path: absolute paths,
    ``..`` segments and symlink escapes are rejected) must exist
    as a regular file within ``DIST_LIMIT`` bytes (FIFOs and
    other non-regular files refuse without blocking) and its
    bytes must match ``sha256``. An all-zero
    placeholder digest is explicitly rejected and can never
    match. Returns None when the binding holds (or is absent),
    else the ``MBPF104`` diagnostic (malformed record) or
    ``MBPF102`` diagnostic (binding failure).
    """
    document = load_toolchain_document(lockfile_path)
    if document is None:
        return None
    record = document.get("distribution")
    if record is None:
        return None
    if not isinstance(record, dict):
        return Diagnostic(
            code="MBPF104",
            stage=STAGE_TOOLCHAIN_MATCH,
            severity=SEVERITY_ERROR,
            explanation="lockfile distribution record is not a mapping",
            location="%s: distribution" % (lockfile_path,),
            remedy="restore a valid lockfile distribution record",
        )
    filename = record.get("file")
    digest = record.get("sha256")
    if not isinstance(filename, str) or not filename:
        return Diagnostic(
            code="MBPF104",
            stage=STAGE_TOOLCHAIN_MATCH,
            severity=SEVERITY_ERROR,
            explanation="lockfile distribution record lacks a file string",
            location="%s: distribution" % (lockfile_path,),
            remedy="restore a valid lockfile distribution record",
        )
    if not is_hex_digest(
        digest.lower() if isinstance(digest, str) else digest
    ):
        return Diagnostic(
            code="MBPF104",
            stage=STAGE_TOOLCHAIN_MATCH,
            severity=SEVERITY_ERROR,
            explanation="lockfile distribution record carries a "
            "malformed sha256 digest",
            location="%s: distribution" % (lockfile_path,),
            remedy="restore a valid lockfile distribution record",
        )
    assert isinstance(digest, str)
    if digest.lower() == "0" * 64:
        return Diagnostic(
            code="MBPF102",
            stage=STAGE_TOOLCHAIN_MATCH,
            severity=SEVERITY_ERROR,
            explanation="lockfile distribution pins the all-zero "
            "placeholder digest",
            location="%s: distribution" % (lockfile_path,),
            remedy="re-pin the lockfile distribution deliberately",
        )
    if os.path.isabs(filename) or ".." in filename.split(os.sep):
        return Diagnostic(
            code="MBPF104",
            stage=STAGE_TOOLCHAIN_MATCH,
            severity=SEVERITY_ERROR,
            explanation="lockfile distribution file %r is outside "
            "the owned lock root" % (filename,),
            location="%s: distribution" % (lockfile_path,),
            remedy="pin distribution bytes beside the lockfile with "
            "a plain relative file name",
        )
    lock_root = os.path.dirname(os.path.abspath(lockfile_path))
    candidate = resolve_under_root(
        os.path.join(lock_root, filename), lock_root
    )
    if candidate is None:
        return Diagnostic(
            code="MBPF104",
            stage=STAGE_TOOLCHAIN_MATCH,
            severity=SEVERITY_ERROR,
            explanation="lockfile distribution file %r resolves "
            "outside the owned lock root" % (filename,),
            location="%s: distribution" % (lockfile_path,),
            remedy="pin distribution bytes beside the lockfile with "
            "a plain relative file name",
        )
    try:
        observed = hash_file_capped(
            candidate, limit=DIST_LIMIT, kind="distribution file"
        ).hexdigest()
    except OSError as exc:
        return Diagnostic(
            code="MBPF102",
            stage=STAGE_TOOLCHAIN_MATCH,
            severity=SEVERITY_ERROR,
            explanation="lockfile distribution file %r is not "
            "readable distribution bytes: %s" % (filename, exc),
            location="%s: distribution" % (lockfile_path,),
            remedy="restore the pinned distribution or re-pin the "
            "lockfile deliberately",
        )
    if observed != digest.lower():
        return Diagnostic(
            code="MBPF102",
            stage=STAGE_TOOLCHAIN_MATCH,
            severity=SEVERITY_ERROR,
            explanation="lockfile distribution file %r hash %s does "
            "not match the pin" % (filename, observed),
            location="%s: distribution" % (lockfile_path,),
            remedy="restore the pinned distribution or re-pin the "
            "lockfile deliberately",
        )
    return None


def admit_tools(
    *,
    lockfile_path: str | None,
    search_paths: tuple[str, ...] = (),
    names: tuple[str, ...] = ("mojo", "llc", "bpftool"),
    for_build: bool = False,
) -> tuple[dict[str, ToolInfo], tuple[Diagnostic, ...]]:
    """Admit named build tools against a lockfile for one build.

    Admits exactly ``names`` (default the build tools ``mojo``,
    ``llc`` and ``bpftool``) through ``execution-contract-v2``: each tool is
    resolved once, hashed, and compared against its lockfile pin
    (entry hash, launcher ``exec`` hash, then the version probe
    through the admitted chain). ``python`` is refused outright:
    the ambient interpreter is observed, never admitted.
    Admission is all-or-nothing: the
    returned mapping holds a present, pin-matched :class:`ToolInfo`
    -- each carrying its :class:`AdmittedExecution` -- per name on
    success and is empty otherwise. Diagnostics use the
    discovery/matching codes (``MBPF102`` pin mismatch,
    ``MBPF103`` missing or broken tool, ``MBPF104`` lockfile
    problem). When the lockfile carries a ``distribution``
    record its closure binding is enforced first: a failed
    binding refuses admission before any tool is examined.
    A missing lockfile is ``MBPF104``, never a silent
    unvalidated build: callers spawn through the admitted
    executions or fail, and no probe runs before the static pin
    check passes. Nothing is compiled here: the build checks the
    dialect of its own program (:func:`frontend_dialect_problem`).
    """
    diagnostics: list[Diagnostic] = []
    for name in names:
        if name not in DISCOVERY_ARGV:
            raise ValueError("admit_tools cannot discover %r" % (name,))
        if name == "python":
            raise ValueError(
                "admit_tools never admits 'python': the ambient "
                "interpreter is observed, never gated"
            )
    if lockfile_path is None:
        diagnostics.append(
            Diagnostic(
                code="MBPF104",
                stage=STAGE_TOOLCHAIN_MATCH,
                severity=SEVERITY_ERROR,
                explanation="no lockfile supplied; locked builds "
                "require lockfile validation",
                location=None,
                remedy="pass the pinned toolchains lockfile",
            )
        )
        return {}, tuple(diagnostics)
    document, _status, lock_diags = load_toolchain_lock(lockfile_path, entire_document=True)
    if document is None:
        diagnostics.extend(lock_diags)
        return {}, tuple(diagnostics)
    tools_table = document["tools"]
    if for_build:
        names = _build_tools(document)
    dist_diag = check_toolchain_distribution(lockfile_path)
    if dist_diag is not None:
        diagnostics.append(dist_diag)
        return {}, tuple(diagnostics)
    trust_root = "lock:%s" % (lockfile_path,)
    by_name: dict[str, ToolInfo] = {}
    failed = False
    for name in names:
        discovery_diagnostics: list[Diagnostic] = []
        match_diagnostics: list[Diagnostic] = []
        tool, tool_matched = _examine_tool(
            name,
            tuple(search_paths),
            tools_table.get(name),
            True,
            lockfile_path,
            trust_root,
            discovery_diagnostics,
            match_diagnostics,
            # The distribution binding held (failure returned
            # above), so probes are allowed here.
            probes_allowed=True,
        )
        diagnostics.extend(discovery_diagnostics)
        diagnostics.extend(match_diagnostics)
        if not tool_matched or tool.status != TOOL_PRESENT:
            failed = True
        else:
            by_name[name] = tool
    if failed:
        return {}, tuple(diagnostics)
    return by_name, tuple(diagnostics)
