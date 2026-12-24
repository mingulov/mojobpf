<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# MojoBPF diagnostics

Every failure the toolchain reports comes out as a stable diagnostic
record with six fields: a frozen machine-readable `code`, the raising
`stage`, a `severity`, a plain-language `explanation`, an optional
`location`, and an optional `remedy`. Codes keep their meaning once
issued; new failures receive new codes. The machine-readable shape is
pinned by `schemas/diagnostics.schema.json`, and every code's exact
rendering plus its neighboring-valid control is pinned by
`tests/compile/test_diagnostic_catalog.py`.

## Reading a diagnostic

The CLI prints one line per diagnostic on stderr:

```
CODE (stage/severity): explanation; location: ...; remedy: ...
```

The `location` and `remedy` parts appear only when the raising layer
knows them. A failing `mojobpf build` exits nonzero (4 for compile
failures, 2 for usage errors such as an unreadable manifest, 3 when
the toolchain itself is unusable) and publishes nothing new: the
failed result claims no artifacts, while earlier successful outputs
stay on disk byte-identical but unclaimed by the failed build.

Program findings point at the offending source. Audit refusals
(`MBPF3xx`) reached through `mojobpf build` carry
`file:line: excerpt`:

```
location: /tmp/.../proj/prog.mojo:18:     ]()
```

Whole-program shape findings, which name no single line, point at the
entry definition instead. Frontend failures (`MBPF106` at
`build.frontend`) carry the Mojo compiler's own `file:line:col`
error line. Backend failures (`MBPF106` at `build.backend`) carry
the backend's first error line; the backend preserves no source
locations, so those stay at the tool level.

## Example transcript: audit failure

The transcript below is the actual output of the installed CLI
building a program that calls a helper through inline assembly
instead of the SDK wrapper (retained from the 0.2.0 run: the
`MBPF306` message and remedy are byte-identical in the current
audit, verified against `src/mojobpf/resources/adapter/audit.py`; paths shortened
to the project):

```
$ mojobpf build --manifest proj/mojobpf.toml --out-dir out \
    --lockfile proj/toolchains.lock.json
MBPF306 (adapter.audit/error): helper invocations must use the reserved call form, never inline assembly: '%11 = call i64 asm sideeffect "call 9", "={r0}"()'; location: /tmp/.../proj/prog.mojo:18:     ](); remedy: use the SDK helper wrappers unchanged
$ echo $?
4
```

Reading it: the audit (`adapter.audit`) refused the program because
the helper call at `prog.mojo` line 18 uses raw inline assembly
(the excerpt shows the closing line of the offending expression).
The fix is the remedy: call the SDK helper wrapper unchanged. Nothing
was emitted; the exit status is 4.

A frontend failure looks like this (same setup, syntactically
invalid source):

```
$ mojobpf build --manifest proj/mojobpf.toml --out-dir out \
    --lockfile proj/toolchains.lock.json
MBPF106 (build.frontend/error): frontend step exited 1; location: proj/prog.mojo:7:12: error: expected argument name; remedy: fix the reported error; --save-temps keeps the full tool log
$ echo $?
4
```

Here the location is the Mojo frontend's own error: file, line 7,
column 12. The full tool log stays in the work directory under
`--save-temps`; when a tool exits nonzero or reports errors, the
diagnostic carries the tool's first error line. The other failure
branches — a step timeout, a spawn failure, a capture failure, a
missing output, or stderr with no error line — quote the tool's
command and keep the expected output path as the location instead.

## How source lines are found

The audit works on LLVM IR, where findings are IR line numbers. After
an adapter failure, and only then, the driver re-emits the failed
program's source with line tables (`-g1`, recorded under the
`build.diagnose` stage) and maps the finding to the author's line.
The mapping is verified before use:

- the re-emitted IR must match the audited IR line for line once
  debug attachments are stripped (a shifted or reordered re-emit
  stands the mapping down);
- the reported path is always the file just built: the frontend
  replays cached line tables for byte-identical sources, so a stale
  path is remapped only after its content verifies byte-identical;
- inlined SDK frames resolve to the outermost call site, the
  author's own line;
- findings without a mappable line fall back to the entry definition
  line when it resolves;
- `MBPF301` is never rewritten: it reports an adapter-internal
  failure, never a program finding, so a source line would
  misdirect.

Anything unverifiable keeps the original diagnostic untouched. Valid
builds never run the re-emit, so valid programs produce
byte-identical objects with or without this machinery.

Two honest limits follow from the same rule. Synthesized globals
(`MBPF309`, for example from exception plumbing) carry no debug
location, and line tables can reorder code on such shapes, so those
findings keep their IR line. The audit's direct consumers (the
adapter service CLI, `tests/compile/unsupported/*.ll` probes) see IR
line locations by design: IR line numbers are that layer's accurate
addresses.

## Catalog

### Toolchain, profile, and build steps (MBPF1xx)

| Code | Stage | Severity | Meaning | Location |
| ---- | ----- | -------- | ------- | -------- |
| MBPF101 | profile.resolve | error | Unknown target profile | Manifest path |
| MBPF102 | toolchain.match | error | Installed tool differs from the lockfile pin, or the admitted frontend emits an LLVM dialect outside the qualified producer contract | Lockfile path and tool |
| MBPF103 | toolchain.discovery | error | Required tool missing from PATH and search paths | `tool:<name>` |
| MBPF104 | toolchain.match | error | Lockfile missing or unreadable | Lockfile path |
| MBPF105 | toolchain.match | note | No lockfile: version validation skipped | None |
| MBPF106 | build.frontend / build.backend / build.setup / build.adapter / build.inputs / build.publish / evidence.publish | error | Build or publication step failed (nonzero exit, tool crash, error marker, missing output, unreadable inputs, input seal/spec mismatch, manifest drift, publication failure) | Tool's first error line, else the expected output path, for frontend/backend tool failures; the failing path (manifest, source, SDK directory, adapter directory/request/response, staged object or evidence, publication inputs) elsewhere |
| MBPF107 | build.backend | error | Built map object leaves the qualified shape (spill gate) | Built object path |

### Manifest and driver gates (MBPF2xx)

| Code | Stage | Severity | Meaning | Location |
| ---- | ----- | -------- | ------- | -------- |
| MBPF201 | manifest.parse | error | Unknown `schema_version` | Manifest path |
| MBPF202 | manifest.parse | error | Unknown manifest field | Manifest path and field |
| MBPF203 | manifest.parse | error | Duplicate program entry name | Manifest path and entry |
| MBPF204 | manifest.parse | error | Duplicate map name | Manifest path and map |
| MBPF205 | manifest.parse | error | Map spec outside the profile vocabulary | Manifest path and map |
| MBPF206 | manifest.parse | error | Section/program-type pair conflict | Manifest path and program |
| MBPF207 | manifest.parse | error | Program source escapes the project directory | Manifest path and source |
| MBPF208 | manifest.parse | error | Program source file missing | Manifest path and source |
| MBPF209 | manifest.parse | error | Manifest unreadable or malformed | Manifest path |
| MBPF210 | manifest.parse | error | Invalid program or map name | Manifest path and name |
| MBPF211 | manifest.parse | error | Capability outside the selected profile | Manifest path |
| MBPF212 | build.adapter | error | Malformed adapter response (fail closed) | Response path |
| MBPF213 | build.setup | error | Program entry is not a supported root | Manifest path and entry |
| MBPF214 | manifest.parse | error | Map name is not a supported map | Manifest path and map |
| MBPF215 | manifest.parse | error | The manifest lists more maps than a source without map declarations can have. Leave maps that the source declares out of the manifest: delete their `[[maps]]` tables | Manifest path |
| MBPF216 | build.backend, adapter.audit | error | Built object disagrees with the manifest (entry counts, maps, license section), or a `[[maps]]` entry disagrees with the map the source declares or with the handle it uses or names one it never uses | Built object path, or manifest path and map |
| MBPF217 | build.setup | error | Program entry disagrees with its section/program-type pair | Manifest path and entry |
| MBPF218 | build.setup | warning | Packaged adapter ran without lockfile pins (not release-qualifying) | Lockfile path |
| MBPF219 | adapter.transform | error | Route dispatch refused (unknown shape, or parsed lowering missing/failed; no silent fallback) | Input IR path |
| MBPF220 | adapter.transform | warning | Parsed lowering left properties unproved (counts and proof codes named; emission unchanged) | Input IR path |

### Audit (MBPF3xx)

All at stage `adapter.audit`, severity `error`. Through `mojobpf
build`, a code below carries a source `file:line: excerpt` when the
finding's line verifies against the re-emitted line tables; anything
unverifiable keeps the original diagnostic untouched. `MBPF301` is
never rewritten (no location by design) and `MBPF309` keeps its IR
line (the frontend preserves no location for synthesized globals).
Six codes have no Mojo spelling — `MBPF304`, `MBPF310`, `MBPF311`,
`MBPF313`, `MBPF315`, `MBPF316` — so they never surface through
`mojobpf build` for programs with CO-RE relocations. Direct-audit consumers see IR `line N`
locations for every code.

The first table is for programs that use `mojobpf.core`. For all others see
[the general rules](#all-programs-without-co-re-relocations).

| Code | Meaning |
| ---- | ------- |
| MBPF301 | Lowering altered body lines beyond the admitted shapes (adapter-internal; report as a bug) |
| MBPF302 | Entrypoint header unexpected, missing, or duplicated |
| MBPF303 | Unreserved external call or declaration, or classifier shape-count mismatch |
| MBPF304 | Unwinding, TLS, constructor, or intrinsic machinery |
| MBPF305 | Floating-point or unsupported vector operation |
| MBPF306 | Helper invocation outside the reserved call form |
| MBPF307 | Map program outside the admitted count families |
| MBPF308 | SSA value used across a call (single-lane pressure) |
| MBPF309 | Module defines globals or unexpected symbols |
| MBPF310 | Stack allocation outside the promoted shapes |
| MBPF311 | Poison/undef, address-space, or pointer-integer operand |
| MBPF312 | Entrypoint calls itself |
| MBPF313 | Reserved helper declaration deviates |
| MBPF314 | Helper operand outside its prepared slot |
| MBPF315 | SSA value used but never defined |
| MBPF316 | Lookup-derived value stored into map memory |
| MBPF317 | Context access outside the admitted shape (tracepoint programs leave the context unused; uprobe programs read exactly the pinned x86-64 register word) |
| MBPF318 | Cannot prove a key consumer reads its exact fresh preparation from the shared key cell |
| MBPF319 | CFG cycle without a header trip-bound proof (only bounded loops admitted: a header `icmp` of a header `phi` against a constant or loop-invariant bound, tested by a loop exit branch that leaves the loop without re-entering, with loop-advancing recurrence; nested loops stay outside the slice) |
| MBPF320 | CFG analysis budget or 128-block limit exhausted |
| MBPF321 | Instruction outside the audited opcode subset (including a second instruction, stray word, or constant expression on one line) |
| MBPF322 | Atomic or volatile memory access (orderings unqualified) |
| MBPF339 | Warning from stage `build.backend`: a loop runs on into its first instruction. Linux 6.6 refuses it, 6.12 and later accept it |

### All programs without CO-RE relocations

They are checked by general rules instead of the shapes the table above
describes, whether they declare their maps in the source or use handles for
the maps of the manifest. They reuse its codes where the meaning is the
same, at stage `adapter.audit`, always with the source line and a
remedy (`tests/compile/test_general_programs.py::test_refused_program_names_code_line_and_remedy`).
Several of these codes do have a Mojo spelling there.

| Code | Meaning for these programs |
| ---- | -------------------------- |
| MBPF302 | The entry is missing, has the wrong signature, or there is a second exported or non-inlined function, or a slot or reserved record is passed to a function that is not inlined |
| MBPF303 | A call with no BPF implementation: an unknown function, printing, an indirect call, a map access outside the entry |
| MBPF304 | A path that aborts, a block copy too long for BPF, or an operation LLVM cannot turn into BPF |
| MBPF305 | Floating point, integers over 64 bits, vectors, or a large struct or array copied as one value |
| MBPF306 | Inline assembly that is not the SDK's |
| MBPF307 | A reserved ring buffer record that is not submitted or discarded once on every path, a second reservation before that, a second `unsafe_reserve_ptr`, or a map handle that is used as a number. Also a constant key past the last entry of an array map, and a value slot that is used but never written |
| MBPF309 | Constant or global data, such as a string or a lookup table |
| MBPF310 | More than 512 bytes of stack, or an array whose length is not constant |
| MBPF311 | A value used before it is set (also `max` and `min` of more than two numbers), a constant shift by the width or more, or a variable shift of a width other than 8, 16, 32 or 64 bits |
| MBPF312 | A function that calls itself |
| MBPF313 | A helper or map operation called with the wrong operands |
| MBPF314 | A helper could read or write past the end of a local variable, or a function that is not inlined past a variable it gets (an access behind a condition is refused if it fits the variable of no call), or the program or a helper past the end of a slot, an event record or a reserved record: the length or the position is too large, or not limited. Or the length can be 0, which the kernel refuses. The verifier does not check this, because it knows only the stack as a whole. Also: a map function without a map handle, a reserved record that is used before the null check or after its release, or one whose size is not a constant |
| MBPF316 | A kernel address (packet pointer, map value, context) stored, used as a key or value, or returned; or a result of `bpf_ringbuf_submit` or `bpf_ringbuf_discard`, which the kernel does not give |
| MBPF318 | A key or value slot from one round of a loop kept after its round |
| MBPF321 | An instruction BPF does not have, or a constant expression that may overflow |
| MBPF322 | Atomic or volatile memory access other than `value.add` and `atomic_add` on a 32-bit or 64-bit integer; also those two on a local variable. An atomic add to packet bytes is not found here: it builds, and the kernel refuses to load the program |
| MBPF335 | A map declaration the kernel cannot create: name, kind, key or value size, `max_entries`, or more than 64 maps; or a key or value type with padding or with a field that is not an integer, named in the message |
| MBPF336 | One map name with different facts, or a map named like another symbol; both declarations are named |
| MBPF337 | Source-declared maps mixed with handles for maps of the manifest (`MapHandle`, `RingbufHandle`) in one program |
| MBPF338 | The source declares maps but the program never uses one, and it does not fit the 1.0 rules (stage `build.frontend`) |

`MBPF310` can also come from stage `build.backend`, when a program
exceeds the stack only after the backend has saved registers on it.
Unrolled loops can keep more values and so need more of it.

Two reads of something unset are not refused, because they are defined
as zero: an element of a local array, and a field that only some of the
alternatives of a choice set, such as the value of an empty `Optional`
read with `unsafe_value()` or behind `or_else`.

Before the driver has compiled the source it cannot tell for certain
whether these rules apply. `MBPF205` and `MBPF213`-`MBPF217` for the
1.0 interface are then reported after the frontend instead of before.

Codes `MBPF323`-`MBPF334` belonged to the validation records that
releases up to 1.0.3 shipped as `mojobpf.validation`. The project's
own test runner still uses them; no `mojobpf` command reports them and
they are never given another meaning.

The internal parsed reader's candidate model uses typed values and CFG
facts. It keeps matching audit codes, including `MBPF316` for storing
address-derived comparison bits and `MBPF305` for unsupported numeric
widths or surviving aggregate/vector runtime types. Its strict internal
specification uses `MBPF202` at `adapter.request` for invalid fields/types.
Reader format and LLVM verifier failures use `MBPF106` at `adapter.parse`
and `adapter.verify`, respectively; this includes verification during
LLVM's debug-info upgrade. The textual lane runs the same verifier
in-lane (`opt -passes=verify` over the input IR after the audit,
before exact-match editing) and reports its failures likewise at
`adapter.verify`; a missing verifier is `MBPF103`. Owned output
open/write/readback failures use `MBPF106` at `adapter.write`. Generated-symbol collisions use `MBPF309`
at `adapter.lower`; unknown lowered globals, cells, helper interfaces or
metadata fail in the finite post-audit or matching source-core stage.
The explicit lowerer removes an owned output if its report cannot be
written and never reports success before verifying the closed output.
It adds the following distinct stages;
these checks do not imply kernel acceptance:

| Code | Stage | Meaning |
| ---- | ----- | ------- |
| MBPF319 | adapter.target / adapter.lower / adapter.lowered | A target-model obligation, attribute/metadata attachment, layout, root/offset alignment, defined-domain or supported/fresh phase is unproved |
| MBPF320 | adapter.resource | A finite type, CFG, alias or provenance analysis budget was exhausted; no success is published |

See [compiler-target-model.md](compiler-target-model.md) for the candidate
subset, strict internal request/report contract and producer trust boundary.

### Object inspection (MBPF4xx)

All at stage `inspect.object`, severity `error`. Locations name the
object path, or the offending section.

| Code | Meaning |
| ---- | ------- |
| MBPF401 | Object missing, unreadable, or not an ELF object |
| MBPF402 | Malformed ELF headers, sections, or tables |
| MBPF403 | License section missing or malformed |
| MBPF404 | Unknown undefined symbols |
| MBPF405 | Map metadata inconsistent |
| MBPF406 | Section or machine outside the profile |
| MBPF407 | Unsupported feature (helper id, map use, relocation) |

### Load and verifier (MBPF5xx)

All at stage `verify.load`, severity `error`. Locations name the
object path.

| Code | Meaning |
| ---- | ------- |
| MBPF501 | `bpftool` could not load the object; the kernel verifier did not refuse it |
| MBPF502 | The kernel verifier refused the program. The message has its words and what to change |

When the verifier refuses a program, the output of
`mojobpf verify --kernel` starts with the reason:

```text
The kernel refused the program: R0 invalid mem access 'map_value_or_null'
  this usually means: a map lookup can find nothing, and the program uses the result without a check.
  what to change: check the result of this same lookup first: `if hit:` before `hit[]`. After bpf_map_lookup, return when `found.is_null()`.
  where: instruction 7 of program refused_null_check: r1 = *(u64 *)(r0 +0)
```

* The first line has the words of the kernel. They are the authority.
  The advice below them covers the common reasons: a missing null check,
  packet or map access without a limit, an access outside a local array or a
  ring buffer record, an index that can be negative, a length that can be 0,
  a loop that is too long or does not end, a ring buffer record that is not
  released, and memory that is read before it is written. A fault of MojoBPF
  itself is named as one. For other words the output says that there is no
  explanation, and shows the last lines of the check or points to the log.
* In the words of the kernel, `off` is where an access starts and `size` is its
  length. `r` is how many bytes of the packet are checked.
* `where` counts instructions as `llvm-objdump -d` does. A function that is
  not inlined is named, and its instructions count on behind the program.
  A line `source` follows only if the object has line information. Objects
  from `mojobpf build` have none.
* The log of the load stands at the end, each line behind `  | `. A log of
  more than 4000 characters goes to a file in the temporary directory
  instead, and the output shows its path. From a log of more than 1100 lines
  the guest delivers the first 100 and the last 1000. A line of more than
  900 bytes is cut.

With `--json` or `--output`, the object `load` of the result has these
fields:

| Field | Value |
| ----- | ----- |
| `attempted`, `exit` | Whether `bpftool` ran, and its exit code |
| `log_excerpt` | The last 4000 characters of the log |
| `log_path` | The file with a longer log, else null. New in 1.1.0 |
| `refusal` | Null, or what the log of a refusal says. New in 1.1.0 |

`refusal` has `words`, `meaning`, `remedy`, `program`, `function`,
`instruction`, `instruction_text`, `source`, `taken_at` (the instruction that
took what is not released) and `kernel_advice` (the suggestion that Linux 7.4
prints). A field is null when the log does not tell it. Scripts should decide
by the exit code, `status` and `classification`, not by these texts.

`mojobpf verify --kernel` has no code for problems with the machine.
Its message says what to do, and none of these counts as a pass.

| Exit | What happened | What to do |
| ---- | ------------- | ---------- |
| 2 | `vng is not on PATH` | Install the package `virtme-ng`. Where there is none, see [step 7 of the quickstart](quickstart.md#7-load-in-a-disposable-guest) |
| 2 | `qemu-system-x86_64 is not on PATH` | Install `qemu-system-x86` (Debian, Ubuntu) or `qemu-system-x86-core` (Fedora) |
| 2 | `this user cannot read the kernel image` | Run the `sudo chmod a+r` command from the message, or use `--release v6.12` |
| 2 | `no image of kernel` | Install the package of that kernel, or use `--release v6.12` |
| 2 | `this user cannot open /dev/kvm` | Only with `--accelerator kvm`: join the `kvm` group, or leave the option out |
| 2 | `this machine has no /dev/kvm` | Only with `--accelerator kvm`: leave the option out |
| 2 | `must name its interpreter directly` | Use another `vng` with `--vng PATH`, such as your distribution's |
| 2 | `cannot tell which program this file starts` | The tool is a wrapper script. Pass the path of `vng` itself with `--vng PATH`, or put QEMU itself first on `PATH` |
| 2 | `vng cannot take the temporary directory` | Set `TMPDIR` to a path without spaces or special characters |
| 2 | `runner admission refused` | With `--kernels-lock`: a tool differs from its pin. Without: a tool did not start or report its version; the message has the last lines it printed |
| 3 | `the guest did not start` | The note ends with the last lines that vng printed |
| 3 | `bpftool reported success, but nothing was loaded` | Check which `bpftool` the guest finds first |
| 3 | `no load attempted: missing-btf` | Use a kernel built with `CONFIG_DEBUG_INFO_BTF=y`, such as `--release v6.12` |
| 3 | `no load attempted: missing-bpftool` | Install a `bpftool` that runs on the guest's kernel in `/usr/local/bin` or `/usr/bin` |
| 3 | `no load attempted: pin-exists` | Choose another path with `--pin-path` |

### Runtime and test (MBPF6xx)

All at stage `test.run`, severity `error`. Locations name the
suite directory; the full suite output is shown above the code.

| Code | Meaning |
| ---- | ------- |
| MBPF601 | Test suite failed (pytest nonzero exit) |

### License and provenance (MBPF7xx)

All at stage `inspect.license`, severity `error`, except `MBPF708`
(`evidence.capture`) and `MBPF710` (`evidence.verify`).

| Code | Meaning | Location |
| ---- | ----- | -------- |
| MBPF701 | Malformed SPDX expression | None |
| MBPF702 | Program grant differs from the declared source license | Program source |
| MBPF703 | Unsupported mixed-license arrangement | Offending file |
| MBPF704 | Declaration pair has no mapping | None |
| MBPF705 | Object license bytes mismatch the declaration | `section:license` |
| MBPF706 | Helper licensing requirements cannot be established | None |
| MBPF707 | Program source lacks a license grant | Program source |
| MBPF708 | Provenance input unreadable (evidence capture) | Input path |
| MBPF709 | GPL-only helper under a non-GPL declaration | None |
| MBPF710 | Evidence verification failed (evidence verify) | Failing input |

## Further reading

- `docs/supported-subset.md` documents the accepted program shapes
  the `MBPF3xx` codes guard.
- `docs/licensing.md` documents the license behavior behind the
  `MBPF7xx` codes.
- `tests/compile/test_diagnostic_catalog.py` pins each code's exact
  rendering with a positive and a neighboring-valid control;
  `tests/packaging/test_installed_diagnostics.py` proves the
  installed wheel surfaces the same diagnostics as the checkout
  driver.
