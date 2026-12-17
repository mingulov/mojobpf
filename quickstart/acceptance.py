# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Cold build already completed: exercise a novice's edit/restore/error loop offline."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from mojobpf.elf_reader import parse_elf, section_bytes
from mojobpf.inspect import object_map_key_sizes, object_map_specs, object_map_value_sizes


def validated(directory):
    p = directory / "xdp_counter.bpf.o"
    image = p.read_bytes()
    elf = parse_elf(image, str(p))
    sections = {s.name: s for s in elf.sections}
    assert image[:7] == b"\x7fELF\x02\x01\x01" and elf.machine == 247 and elf.objtype == 1
    assert any(s.name == "xdp_entry" and s.shndx == sections["xdp"].index for s in elf.symbols)
    assert sections[".BTF"].size > 0
    assert section_bytes(elf, sections["license"]) == b"Apache-2.0 WITH LLVM-exception\x00"
    assert object_map_specs(str(p)) == (("mojobpf_map0", 2, 1),)
    assert object_map_key_sizes(str(p)) == {"mojobpf_map0": 4}
    assert object_map_value_sizes(str(p)) == {"mojobpf_map0": 8}
    instructions = section_bytes(elf, sections["xdp"])
    helpers = [int.from_bytes(instructions[i+4:i+8], "little") for i in range(0, len(instructions), 8)
               if instructions[i] == 0x85 and instructions[i+1] == 0]
    assert sorted(helpers) == [1, 2], helpers
    digest = hashlib.sha256(image).hexdigest()
    ev = (directory / "xdp_counter.evidence.json").read_bytes()
    report = json.loads(ev)
    assert report["success"] and report["outputs"] == [{"path": p.name, "sha256": digest, "size": len(image)}]
    return digest, hashlib.sha256(ev).hexdigest(), instructions


def run():
    original = validated(ROOT / "out")
    cache = {p: p.stat().st_mtime_ns for p in (ROOT / "quickstart/.pixi/lower").glob("*/mojobpf-lower")}
    assert len(cache) == 1
    with tempfile.TemporaryDirectory(prefix="new mojo user ") as home:
        work = Path(home)
        shutil.copytree(ROOT / "examples/xdp_counter", work / "my counter")
        src = work / "my counter/counter.mojo"
        initial = src.read_bytes()
        assert initial.count(b"old + 1") == 1
        cmd = ["sh", str(ROOT / "quickstart/counter"), "--manifest", "my counter/mojobpf.toml", "--out-dir", "out/mine"]
        dest = work / "out/mine"
        # A conflicting executable before the real host LLVM must never run.
        trap = work / "decoys"
        trap.mkdir()
        for name in ("llc", "llvm-config", "opt", "bpftool", "gcc", "g++", "cmake"):
            tool = trap / name
            tool.write_text("#!/bin/sh\n: > \"$BAD_HOST_TOOL\"\nexit 19\n")
            tool.chmod(0o755)
        marker = work / "host tool ran"
        env = dict(os.environ, PATH=str(trap) + os.pathsep + os.environ["PATH"],
                   BAD_HOST_TOOL=str(marker), PIXI_OFFLINE="true")
        def replay(ok):
            res = subprocess.run(cmd, cwd=work, env=env, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True)
            print(res.stdout, flush=True)
            assert (res.returncode == 0) == ok
            assert ("ELF inspection OK:" in res.stdout) == ok
            assert not marker.exists()
        replay(True)
        assert validated(dest)[0] == original[0], "offline unchanged rebuild changed ELF"
        src.write_bytes(initial.replace(b"old + 1", b"old + 2"))
        replay(True)
        edited = validated(dest)
        assert all(a != b for a, b in zip(original, edited)), "source edit did not change code, ELF and evidence"
        src.write_bytes(initial)
        replay(True)
        restored = validated(dest)
        assert restored[0] == original[0] and restored[2] == original[2]
        src.write_bytes(initial + b"\nthis is not valid Mojo !!!!!\n")
        replay(False)
        assert validated(dest) == restored, "failed build replaced previous good artifacts"
        assert cache == {p: p.stat().st_mtime_ns for p in cache}, "unchanged lowerer rebuilt"
        # An explicit bad config is an error even when working LLVM is
        # installed in the same Pixi environment and available on PATH.
        bad = work / "wrong-llvm"
        for expected in ("has no LLVMConfig.cmake", "requires 22.1.x"):
            result = subprocess.run(cmd, cwd=work, env=dict(env, LLVM_DIR=str(bad)),
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            assert result.returncode != 0 and expected in result.stdout, result.stdout
            assert "ELF inspection OK:" not in result.stdout
            bad.mkdir(exist_ok=True)
            (bad / "LLVMConfig.cmake").write_text(
                "set(LLVM_VERSION_MAJOR 21)\nset(LLVM_VERSION_MINOR 1)\nset(LLVM_PACKAGE_VERSION 21.1.8)\n")
    print("Verified original/edited/restored ELF SHA-256:", original[0], edited[0], restored[0])


if __name__ == "__main__":
    run()
