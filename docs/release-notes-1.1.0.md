<!-- DRAFT: 1.1.0 is not released. Complete these notes and remove this line before the release. -->
<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF 1.1.0

## Upgrading: Python modules that are gone

The package now contains only what the `mojobpf` commands and the
documented Python interface use. The names below were in releases up to
1.0.3 and are gone since 1.1.0. The options of the `mojobpf` commands and
the objects that they build do not change through this removal.

| Gone since 1.1.0 | Use instead |
|---|---|
| `python -m mojobpf.verify` | `mojobpf verify`, with the same options. The old form now prints this advice and exits 2; it checks nothing. |
| `sdk.check_mojo_file`, `sdk.check_mojo_imports`, `sdk.ImportViolation` | `mojobpf check --manifest mojobpf.toml --lockfile toolchains.local.lock.json`. It compiles the program and refuses a module or name that the SDK does not have. Without `--lockfile` it does not compile and does not see such an error; `mojobpf lock` writes that file. No Python function checks a single file or a string. |
| `mojobpf.validation`, with `mojobpf.validation.models` and `mojobpf.validation.aggregate` | No replacement in the package. These are the records of the project's own test runner. Keep your own copy if you need them; the current source is in [`ci/validation`](https://github.com/mingulov/mojobpf/tree/main/ci/validation) and may change without notice. |
| `export_schema_bundle`, `verify_schema_bundle` and the installed files `cost`, `fixture`, `result`, `run-plan`, `size-budget` and `target` `.schema.json` in `share/mojobpf/schemas/` | No replacement. The `artifact`, `diagnostics`, `evidence` and `manifest` schemas are still installed there. |
| `mojobpf.target_controller` | No replacement. To load one object in a disposable guest and unload it again, use `mojobpf verify --kernel`. |

`import mojobpf.validation` and `import mojobpf.target_controller` now fail
with `ModuleNotFoundError`. The diagnostic codes `MBPF323` to `MBPF334`
belonged to the validation records; no command reports them, and they will
not get another meaning.

## Upgrading: `mojobpf verify --kernel` has new defaults

Up to 1.0.3 the command worked only in a checkout of MojoBPF. It accepted
only the tools that `ci/kernels.lock.json` names, and loaded the object in
Linux 6.12 on an emulated processor. Now it uses the `vng` and QEMU that you
have installed, the kernel of your machine, and KVM if you may open
`/dev/kvm`. The result says that no pin was enforced. To keep the old
behaviour, for example in a script that reads only the exit code, add
`--kernels-lock ci/kernels.lock.json`.

## Upgrading: lock files and `doctor`

`mojobpf doctor` and the new `mojobpf lock` record the version of `llc`. A
lock file made for an earlier release has `LLVM (http://llvm.org/):` in its
place and keeps working. A lock file made with 1.1.0 does not work with an
earlier release.

`mojobpf doctor --strict` now also fails when `mojobpf-lower` or `opt` is
missing or broken, because a build needs both.

## The kernel's reason comes first

When the kernel verifier refuses an object, `mojobpf verify --kernel` now
starts with the reason in the verifier's words, then says what it usually
means, what to change and which instruction it is about. See
[load and verifier](diagnostics.md#load-and-verifier-mbpf5xx).
