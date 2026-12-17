# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Compile and inspect a source manifest. No loader, network or guest calls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))
from mojobpf.build import BuildRequest, build_project, default_adapter_path
from mojobpf.inspect import verify_object
from mojobpf.manifest import parse_manifest
from mojobpf.execution import sha256_file
from mojobpf.diagnostics import MojobpfError


class SetupError(Exception):
    pass


def command(args, *, capture=False, env=None):
    return subprocess.run([str(s) for s in args], check=True, text=True, env=env,
                          stdout=subprocess.PIPE if capture else None).stdout


def required(path):
    if not path.is_file() or not os.access(path, os.X_OK):
        raise SetupError(f"missing executable {path}; run pixi reinstall --manifest-path {HERE / 'pixi.toml'}")
    return path


def configure(prefix):
    bin = prefix / "bin"
    cmake = required(bin / "cmake")
    llvm_dir = os.environ.get("LLVM_DIR")
    if not llvm_dir:
        llvm_dir = command([required(bin / "llvm-config"), "--cmakedir"], capture=True).strip()
    llvm_dir = Path(llvm_dir).resolve()
    if not (llvm_dir / "LLVMConfig.cmake").is_file():
        raise SetupError(f"LLVM_DIR={llvm_dir} has no LLVMConfig.cmake; unset LLVM_DIR to use the locked compiler")
    # Separate caches for different explicit installations; Ninja tracks the
    # C++ sources/headers. Never configure a build in the caller's project.
    key = hashlib.sha256(f"{prefix}\n{llvm_dir}".encode()).hexdigest()[:20]
    build = HERE / ".pixi" / "lower" / key
    triplet = "x86_64-conda-linux-gnu"
    cmake_tools = {"C_COMPILER": "gcc", "CXX_COMPILER": "g++", "AR": "ar",
                   "RANLIB": "ranlib", "LINKER": "ld"}
    command([cmake, "-S", ROOT / "compiler", "-B", build, "-G", "Ninja",
             "-DBUILD_TESTING=OFF", "-DCMAKE_BUILD_TYPE=Release",
             f"-DCMAKE_PREFIX_PATH={prefix}", f"-DLLVM_DIR={llvm_dir}",
             f"-DCMAKE_MAKE_PROGRAM={required(bin / 'ninja')}",
             *(f"-DCMAKE_{key}={required(bin / (triplet + '-' + name))}"
               for key, name in cmake_tools.items())])
    command([cmake, "--build", build, "--target", "mojobpf-lower", "--parallel", "2"])
    return build


def selected(build):
    version, cfg, bindir, library, includes = (build / "mojobpf-llvm.txt").read_text().splitlines()
    if not re.fullmatch(r"22\.1\.\d+", version):
        raise SetupError(f"incompatible LLVM {version}; select LLVM 22.1.x with LLVM_DIR")
    bindir, library = Path(bindir), Path(library).resolve()
    tools = {n: required(bindir / n) for n in ("llc", "llvm-config", "opt")}
    if command([tools["llvm-config"], "--version"], capture=True).strip() != version:
        raise SetupError("llvm-config does not match the selected CMake package; correct LLVM_DIR")
    if Path(command([tools["llvm-config"], "--cmakedir"], capture=True).strip()).resolve() != Path(cfg).resolve():
        raise SetupError("llvm-config points to a different CMake package; correct LLVM_DIR")
    for name in ("llc", "opt"):
        output = command([tools[name], "--version"], capture=True)
        if not re.search(r"\bversion\s+" + re.escape(version) + r"\b", output):
            raise SetupError(f"{tools[name]} does not report LLVM {version}; correct LLVM_DIR")
        if name == "llc" and not re.search(r"^\s*bpfel\s+-", output, re.MULTILINE):
            raise SetupError(f"{tools[name]} lacks the BPF little-endian backend; select BPF-enabled LLVM")
    header = next((Path(p) / "llvm/Config/llvm-config.h" for p in includes.split(";")
                   if (Path(p) / "llvm/Config/llvm-config.h").is_file()), None)
    if header is None or f'#define LLVM_VERSION_STRING "{version}"' not in header.read_text().splitlines():
        raise SetupError(f"headers do not identify LLVM {version}; correct LLVM_DIR")
    lower = required(build / "mojobpf-lower")
    # Ask the Linux dynamic linker which shared LLVM this new ELF really opens.
    trace = command([lower], env={**os.environ, "LD_TRACE_LOADED_OBJECTS": "1"}, capture=True)
    libs = re.findall(r"^\s*libLLVM[^ ]* => (.+?) \(0x[0-9a-f]+\)", trace, re.MULTILINE)
    if len(libs) != 1 or Path(libs[0]).resolve() != library:
        raise SetupError(f"lowerer did not link the selected {library}; correct LLVM_DIR and rebuild")
    return version, tools, library, header, lower


def immutable(path, data):
    """Create once; never rewrite a reviewed lock or silently accept damage."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as out:
            out.write(data)
    except FileExistsError:
        if path.read_bytes() != data:
            raise SetupError(f"cached lock {path} differs; move aside its cache directory and rerun")


def local_lock(build, mojo, selected_llvm):
    version, tools, library, header, lower = selected_llvm
    inputs = (HERE / "pixi.lock").read_bytes()
    # Keep upstream packaged-adapter trust independent of this machine's
    # compiler observations. Use the reviewed service and sibling identities.
    adapter = json.loads((ROOT / "toolchains.lock.json").read_bytes())["adapter"]
    # Key the receipt by the *declared inputs*, not by the binaries being
    # checked. Otherwise replacing a tool would silently generate a new pin
    # on every warm invocation. Editing the user's Mojo program does not
    # change this key; a reviewed compiler source or SDK update can.
    epoch = hashlib.sha256(inputs)
    epoch.update(json.dumps(adapter, sort_keys=True).encode())
    compiler = ROOT / "compiler"
    sources = [compiler / "CMakeLists.txt", compiler / "tools/mojobpf-lower.cpp"]
    sources += sorted((compiler / "lib").glob("*.cpp"))
    sources += sorted((compiler / "include").rglob("*.h"))
    for src in sources:
        epoch.update(str(src.relative_to(compiler)).encode() + b"\0")
        epoch.update(hashlib.sha256(src.read_bytes()).digest())
    dest = build / "locks" / epoch.hexdigest()
    files = {name: {"path": str(path), "sha256": sha256_file(str(path))}
             for name, path in {**tools, "library": library, "header": header, "lower": lower}.items()}
    mojo_sha = sha256_file(str(mojo))
    cached = dest / "compiler.json"
    if cached.exists():
        try:
            old = json.loads(cached.read_bytes())
            same = (old["selected_llvm"] == {"version": version, "files": files}
                    and old["tools"]["mojo"]["sha256"] == mojo_sha
                    and old["tools"]["llc"]["sha256"] == files["llc"]["sha256"])
        except (ValueError, KeyError, TypeError):
            same = False
        if not same:
            raise SetupError(f"installed compiler differs from {cached}; restore the locked environment before proceeding")
    record = {
        "schema_version": 1, "purpose": "compile-only", "adapter": adapter,
        "distribution": {"kind": "pixi-lock", "file": "pixi.lock",
                         "sha256": hashlib.sha256(inputs).hexdigest()},
        "tools": {name: {"version": command([path, "--version"], capture=True).splitlines()[0].strip(),
                         "sha256": sha256_file(str(path))}
                  for name, path in (("mojo", mojo), ("llc", tools["llc"]))},
        "selected_llvm": {"version": version, "files": files},
    }
    data = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
    immutable(dest / "pixi.lock", inputs)
    immutable(dest / "compiler.json", data)
    return dest / "compiler.json"


def compile_source(manifest_path, out, lock):
    manifest = parse_manifest(str(manifest_path))
    result = build_project(BuildRequest(str(manifest_path), str(out), default_adapter_path(), lockfile_path=str(lock)))
    if not result.success:
        for d in result.diagnostics:
            print(f"{d.code} [{d.stage}]: {d.explanation}; {d.location or ''}; {d.remedy}", file=sys.stderr)
        raise SetupError("build failed; no new successful object is reported. Correct the source or toolchain and rerun.")
    evidence = next(Path(a.path) for a in result.artifacts if a.role == "evidence")
    record = json.loads(evidence.read_bytes())
    outputs = {o["path"]: (o["size"], o["sha256"]) for o in record["outputs"]}
    if not record["success"]:
        raise SetupError(f"unsuccessful build evidence: {evidence}")
    for artifact in result.artifacts:
        if artifact.role != "object":
            continue
        path = Path(artifact.path)
        if outputs.get(path.name) != (path.stat().st_size, sha256_file(str(path))):
            raise SetupError(f"object does not match its evidence: {path}")
        report = verify_object(str(path), manifest.target.profile,
                               manifest.artifact.source_license, manifest.artifact.kernel_license)
        if not report.ok:
            raise SetupError(f"ELF inspection failed at {path}: {report.to_dict()}")
        print(f"ELF inspection OK: {path}\n  SHA-256: {outputs[path.name][1]}")
        for observation in report.observations:
            print(f"  {observation.explanation}")
    print(f"Evidence: {evidence}\nLocal tool identities: {lock}\nCompile-only: no program loaded or attached.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--invoked-from", type=Path, required=True, help=argparse.SUPPRESS)
    p.add_argument("--manifest", type=Path, default=ROOT / "examples/xdp_counter/mojobpf.toml")
    p.add_argument("--out-dir", type=Path, default=Path("out"))
    args = p.parse_args()
    os.chdir(args.invoked_from)
    prefix = Path(os.environ["CONDA_PREFIX"]).resolve()
    if not Path(sys.executable).resolve().is_relative_to(prefix):
        raise SetupError("Python does not belong to the selected Pixi environment; invoke sh quickstart/counter")
    # No PATH fallback to host developer tools. Pixi supplies the C++ driver,
    # binutils and libc development sysroot; only the host Linux runtime is used.
    os.environ["PATH"] = str(prefix / "bin")
    for k in ("CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "CPATH", "CPLUS_INCLUDE_PATH",
              "C_INCLUDE_PATH", "LIBRARY_PATH", "LD_LIBRARY_PATH", "CMAKE_TOOLCHAIN_FILE"):
        os.environ.pop(k, None)
    build = configure(prefix)
    selection = selected(build)
    version, tools, library, header, lower = selection
    mojo = required(prefix / "bin/mojo")
    os.environ.update(PATH=os.pathsep.join(map(str, (build, tools["llc"].parent, prefix / "bin"))),
                      MODULAR_HOME=str(prefix / "share/max"), MOJOBPF_LOWER=str(lower),
                      MOJOBPF_OPT=str(tools["opt"]), MOJOBPF_LLVM_CONFIG=str(tools["llvm-config"]))
    print(f"LLVM {version}: headers {header}; linked {library}; backend {tools['llc']}", flush=True)
    compile_source(args.manifest.resolve(), args.out_dir.resolve(), local_lock(build, mojo, selection))


if __name__ == "__main__":
    try:
        main()
    except (SetupError, OSError, subprocess.SubprocessError, MojobpfError) as exc:
        sys.exit(f"quickstart: {exc}")
