<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF 1.1.0

You can now write XDP programs with maps of your own, with ordinary `if`
statements and loops, and check them against your own kernel.

## New

* **Declare maps in the source.** `ArrayMap`, `HashMap`, `LruHashMap`,
  `PercpuArrayMap` and `PercpuHashMap` take your names, sizes and types. A
  program may use up to 64 of them, and the manifest needs no map table. See
  the [SDK](https://github.com/mingulov/mojobpf/blob/v1.1.0/docs/sdk.md#maps).
* **Free names.** The entry, the maps and the number of their entries are
  yours, also for the maps of the manifest, and every profile takes every map
  kind. A ring buffer may have any size that the kernel accepts.
* **Struct keys and values**, `FixedArray` inside them, and atomic add
  (`value.add`, `atomic_add`). `update` takes `BPF_ANY`, `BPF_NOEXIST` and
  `BPF_EXIST`.
* **Free control flow.** Loops, inlined functions and any number of helper
  calls. The build no longer matches your program against known shapes; the
  kernel verifier decides whether it is safe. Old map handles and programs
  with CO-RE relocations are compiled the same way.
* **A warning for a lookup without a check** (`MBPF340`), with the map and the
  line, before the kernel refuses the program.
* **More arithmetic.** Integers of 8 to 64 bits, signed `//`, `%` and `/`,
  and the functions of `std.bit`.
* **A new first example**,
  [protocol_counter](https://github.com/mingulov/mojobpf/blob/v1.1.0/examples/protocol_counter/README.md):
  packets and bytes per IP protocol.
* **`mojobpf lock`** writes a lock file for the tools on your machine.
* **Refusals are explained.** When the kernel refuses an object,
  `mojobpf verify --kernel` starts with the reason in the kernel's words,
  then says what it usually means, what to change and which instruction.

## Changed

* **`mojobpf verify --kernel`** used to work only in a checkout of MojoBPF,
  with the tools that `ci/kernels.lock.json` names, on Linux 6.12 with an
  emulated processor. Now it uses your `vng` and QEMU, the kernel of your
  machine, and KVM if you may open `/dev/kvm`. The result says that no pin
  was enforced. To keep the old behaviour, for example in a script that reads
  only the exit code, add `--kernels-lock ci/kernels.lock.json`.
* **Lock files** pin the build scripts of the package as well as your tools.
  A lock file from an earlier release is refused with `MBPF102`; write it
  again with `mojobpf lock --force`.
* **`mojobpf doctor --strict`** now also fails when `mojobpf-lower` or `opt`
  is missing, broken or from another version, because a build needs both.
* **Build records** now name `mojobpf-lower` and `opt` too, with version and
  hash. The step between them is `ir-adapter`, without the name of a route.

## Fixed

* The `mojobpf-lower` of 1.0.1 to 1.0.3 refused an input of 16 KiB or more
  whose size was a multiple of 4096 bytes.

## Gone

The package now holds only what the `mojobpf` commands and the documented
Python interface use. These names are gone:

| Gone since 1.1.0 | Use instead |
|---|---|
| `python -m mojobpf.verify` | `mojobpf verify`, with the same options. The old form prints this advice and exits 2; it checks nothing. |
| `sdk.check_mojo_file`, `sdk.check_mojo_imports`, `sdk.ImportViolation` | `mojobpf check --manifest mojobpf.toml --lockfile toolchains.local.lock.json`. It compiles the program and refuses a module or name that the SDK does not have. Without `--lockfile` it does not compile and does not see such an error. No Python function checks a single file or a string. |
| `mojobpf.validation`, `mojobpf.validation.models`, `mojobpf.validation.aggregate` | No replacement. These are records of the project's own test runner. Keep your own copy if you need them; the current source is in [`ci/validation`](https://github.com/mingulov/mojobpf/tree/main/ci/validation) and may change without notice. |
| `export_schema_bundle`, `verify_schema_bundle`, and the installed `cost`, `fixture`, `result`, `run-plan`, `size-budget` and `target` `.schema.json` files in `share/mojobpf/schemas/` | No replacement. The `artifact`, `diagnostics`, `evidence` and `manifest` schemas are still installed. |
| `allowed_map_types`, `allowed_key_types`, `allowed_value_types`, `allowed_max_entries` and `allowed_ringbuf_sizes` of `TargetProfile` | No replacement. Every profile takes every map kind and size. |
| `mojobpf.target_controller` | `mojobpf verify --kernel` loads one object in a disposable virtual machine and unloads it. |

`import mojobpf.validation` and `import mojobpf.target_controller` now raise
`ModuleNotFoundError`. The codes `MBPF323` to `MBPF334` belonged to the
validation records. No command reports them, and they will not get another
meaning.

## Upgrade

1. Build `mojobpf-lower` again from the 1.1.0 sources and install the new
   wheel.
2. Run `mojobpf lock --force` in projects that have a lock file of their own.
3. Scripts around `verify --kernel`: see **Changed** above.

Programs and manifests written for 1.0 keep building.

## Known limits

* The only tracepoint is `syscalls:sys_enter_getpid`.
* Ring buffers must be declared in the manifest; such a program cannot also
  declare maps in the source.
* CO-RE covers one field read and one existence check.
* The build accepts only programs under `Apache-2.0 WITH LLVM-exception`.
* Keys and values of a struct type are described by their size only, so
  `bpftool` shows bytes.
* The build does not check a variable array index; the kernel does, and only
  against the whole map value or stack.
* The [supported subset](https://github.com/mingulov/mojobpf/blob/v1.1.0/docs/supported-subset.md)
  and [compatibility](https://github.com/mingulov/mojobpf/blob/v1.1.0/docs/compatibility.md)
  list the rest.
