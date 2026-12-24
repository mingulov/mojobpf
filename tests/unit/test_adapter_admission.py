# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""The adapter's admission descriptor: origin, pins, and strictness.

The committed ``admission.json`` equals what the capability registry
generates; the reviewed lockfile pins the adapter service and every
sibling file; the host lookup and the adapter subprocess admit the same
profiles without importing the registry, and both refuse the same
malformed descriptors.

Standard library only; no compiler is started.
"""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

ADAPTER_DIR = os.path.join(
    REPO_ROOT, "src", "mojobpf", "resources", "adapter"
)
SERVICE = os.path.join(ADAPTER_DIR, "adapter_service.py")

_spec = importlib.util.spec_from_file_location(
    "generate_admission",
    os.path.join(REPO_ROOT, "tools", "generate_admission.py"),
)
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)


def test_admission_descriptor_matches_the_registry(tmp_path, monkeypatch):
    from mojobpf.capabilities import SUPPORTED_PROFILES, lookup_profile

    assert tool.main(["--check"]) == 0
    for profile_id, literal in SUPPORTED_PROFILES.items():
        assert lookup_profile(profile_id) == literal, profile_id
    stale = tmp_path / "admission.json"
    stale.write_bytes(tool.render_admission() + b" ")
    monkeypatch.setattr(tool, "ADMISSION", str(stale))
    assert tool.main(["--check"]) == 1
    assert tool.main([]) == 0
    assert tool.main(["--check"]) == 0


def test_lockfile_pins_every_adapter_sibling():
    # The lockfile's adapter record must pin exactly the sibling
    # set the driver enforces: a missing pin refuses with MBPF104
    # and a stale pin refuses with MBPF102, so drift between the
    # tuple, the packaged bytes, and the lock breaks every
    # default-adapter build loudly here instead of downstream.
    from mojobpf.build import ADAPTER_SIBLING_FILES

    with open(
        os.path.join(REPO_ROOT, "toolchains.lock.json"),
        encoding="utf-8",
    ) as handle:
        lock = json.load(handle)
    with open(SERVICE, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    assert lock["adapter"]["service_sha256"] == digest
    siblings = lock["adapter"]["siblings"]
    assert set(siblings) == set(ADAPTER_SIBLING_FILES), (
        sorted(siblings),
        sorted(ADAPTER_SIBLING_FILES),
    )
    for name in ADAPTER_SIBLING_FILES:
        with open(
            os.path.join(ADAPTER_DIR, name), "rb"
        ) as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        assert siblings[name] == digest, name


def _write_admission_probe_request(parent, profile_id):
    request_path = os.path.join(parent, "req.json")
    response_path = os.path.join(parent, "resp.json")
    with open(request_path, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "schema_version": 1,
                "input_ir": os.path.join(parent, "missing.ll"),
                "manifest_path": os.path.join(parent, "missing.toml"),
                "profile_id": profile_id,
                "output_dir": os.path.join(parent, "out"),
                "diagnostic_mode": "text",
            },
            handle,
        )
    return request_path, response_path


def _run_service_script(service_path, request_path, response_path, env):
    proc = subprocess.run(
        [
            sys.executable,
            service_path,
            "--request",
            request_path,
            "--response",
            response_path,
        ],
        cwd=os.path.dirname(response_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=300,
        env=env,
    )
    with open(response_path, encoding="utf-8") as handle:
        return proc.returncode, json.load(handle), proc.stderr


def test_host_and_adapter_agree_without_live_registry():
    from mojobpf import capabilities as capabilities_module

    saved = dict(capabilities_module.SUPPORTED_PROFILES)
    try:
        clone_id = "linux-bpfel-v3-review-clone"
        capabilities_module.SUPPORTED_PROFILES[clone_id] = saved[
            "linux-bpfel-v3"
        ]
        try:
            capabilities_module.lookup_profile(clone_id)
        except capabilities_module.ProfileError as exc:
            assert exc.diagnostic.code == "MBPF101", exc.diagnostic
        else:
            raise AssertionError("host admitted a registry-only clone")
        del capabilities_module.SUPPORTED_PROFILES["linux-bpfel-v3"]
        resolved = capabilities_module.lookup_profile("linux-bpfel-v3")
        assert resolved.profile_id == "linux-bpfel-v3"
        assert capabilities_module.helpers_for_profile(
            "linux-bpfel-v3"
        ) == (1, 2, 3, 5, 8, 14, 130)
    finally:
        capabilities_module.SUPPORTED_PROFILES.clear()
        capabilities_module.SUPPORTED_PROFILES.update(saved)
    assert capabilities_module.SUPPORTED_PROFILES == saved
    parent = tempfile.mkdtemp(prefix="mojobpf-adapter-agree-")
    try:
        fake = os.path.join(parent, "fake-site")
        pkg = os.path.join(fake, "mojobpf")
        os.makedirs(pkg)
        with open(
            os.path.join(pkg, "__init__.py"), "w", encoding="utf-8"
        ) as handle:
            handle.write("")
        with open(
            os.path.join(pkg, "capabilities.py"), "w", encoding="utf-8"
        ) as handle:
            handle.write(
                "raise RuntimeError("
                "'the adapter must never import the host registry')\n"
            )
        clean_env = dict(os.environ)
        clean_env.pop("PYTHONPATH", None)
        trap_env = dict(clean_env)
        trap_env["PYTHONPATH"] = fake
        seen = {}
        for label, env in (
            ("clean", clean_env),
            ("import-trap", trap_env),
        ):
            probe_dir = os.path.join(
                parent, label
            )
            os.makedirs(probe_dir)
            request_path, response_path = (
                _write_admission_probe_request(
                    probe_dir, "linux-bpfel-v3-review-clone"
                )
            )
            code, response, err = _run_service_script(
                SERVICE, request_path, response_path, env
            )
            assert code == 1, (label, code, response)
            assert response["ok"] is False
            assert len(response["diagnostics"]) == 1
            diagnostic = response["diagnostics"][0]
            assert diagnostic["code"] == "MBPF212", diagnostic
            assert diagnostic["stage"] == "adapter.request", (
                diagnostic
            )
            assert "unsupported target profile" in diagnostic[
                "explanation"
            ], diagnostic
            assert err == "", (label, err)
            seen[label] = (
                code,
                diagnostic["code"],
                diagnostic["stage"],
            )
            request_path, response_path = (
                _write_admission_probe_request(
                    probe_dir, "linux-bpfel-v3"
                )
            )
            code, response, err = _run_service_script(
                SERVICE, request_path, response_path, env
            )
            assert code == 1, (label, code, response)
            assert response["ok"] is False
            assert len(response["diagnostics"]) == 1
            diagnostic = response["diagnostics"][0]
            assert diagnostic["code"] == "MBPF212", diagnostic
            assert diagnostic["stage"] == "adapter.request", (
                diagnostic
            )
            assert "input IR not found" in diagnostic[
                "explanation"
            ], diagnostic
            assert err == "", (label, err)
            seen[label] = seen[label] + (
                code,
                diagnostic["code"],
                diagnostic["stage"],
            )
        assert seen["clean"] == seen["import-trap"], seen
    finally:
        shutil.rmtree(parent, ignore_errors=True)


def _malformed_admission_entries():
    """Yield ``(label, entry)`` pairs every route must reject.

    Each entry breaks the descriptor contract a different way
    (shapes the host lookup fails closed on with ``MBPF101``);
    the agreement test below proves the adapter fails
    closed on the same inputs with host-lookup strictness.
    """
    document = json.loads(tool.render_admission())
    good = document["profiles"]["linux-bpfel-v3"]

    def _variant(**overrides):
        entry = dict(good)
        entry.update(overrides)
        return entry

    yield "empty-entry", {}
    yield (
        "missing-helper-ids",
        {k: v for k, v in good.items() if k != "helper_ids"},
    )
    yield (
        "missing-profile-id",
        {k: v for k, v in good.items() if k != "profile_id"},
    )
    extra = _variant()
    extra["never-a-field"] = 1
    yield "extra-field", extra
    yield "helper-ids-as-strings", _variant(helper_ids=["1"])
    yield "pairs-not-pairs", _variant(allowed_pairs=[["xdp"]])
    yield "flag-as-int", _variant(core_supported=1)
    yield "empty-text", _variant(byte_order="")
    yield (
        "key-disagreement",
        _variant(profile_id="linux-bpfel-v3-hash"),
    )
    yield "non-object-entry", []


def test_host_and_adapter_agree_on_malformed_descriptors():
    from mojobpf import capabilities as capabilities_module

    parent = tempfile.mkdtemp(prefix="mojobpf-adapter-malformed-")
    try:
        fake = os.path.join(parent, "fake-site")
        pkg = os.path.join(fake, "mojobpf")
        os.makedirs(pkg)
        with open(
            os.path.join(pkg, "__init__.py"), "w", encoding="utf-8"
        ) as handle:
            handle.write("")
        with open(
            os.path.join(pkg, "capabilities.py"), "w", encoding="utf-8"
        ) as handle:
            handle.write(
                "raise RuntimeError("
                "'the adapter must never import the host registry')\n"
            )
        clean_env = dict(os.environ)
        clean_env.pop("PYTHONPATH", None)
        trap_env = dict(clean_env)
        trap_env["PYTHONPATH"] = fake
        for label, entry in _malformed_admission_entries():
            try:
                capabilities_module._decode_profile(
                    "linux-bpfel-v3", entry
                )
            except capabilities_module.ProfileError as exc:
                assert "admission.json" in exc.diagnostic.remedy
                assert exc.diagnostic.code == "MBPF101", (
                    label, exc.diagnostic
                )
            else:
                raise AssertionError(
                    "host admitted malformed entry %r" % label
                )
            malformed = {
                "schema_version": 1,
                "generated_from": "malformed-descriptor probe",
                "profiles": {"linux-bpfel-v3": entry},
            }
            lane = os.path.join(parent, label)
            os.makedirs(lane)
            lane_service = os.path.join(
                lane, "adapter_service.py"
            )
            shutil.copyfile(SERVICE, lane_service)
            with open(
                os.path.join(lane, "admission.json"),
                "w", encoding="utf-8",
            ) as handle:
                json.dump(malformed, handle)
            for env_label, env in (
                ("clean", clean_env),
                ("import-trap", trap_env),
            ):
                probe = os.path.join(lane, env_label)
                os.makedirs(probe)
                request_path, response_path = (
                    _write_admission_probe_request(
                        probe, "linux-bpfel-v3"
                    )
                )
                code, response, err = _run_service_script(
                    lane_service, request_path, response_path,
                    env,
                )
                assert code == 1, (
                    label, env_label, code, response
                )
                assert response["ok"] is False, (
                    label, env_label
                )
                assert len(response["diagnostics"]) == 1, (
                    label, env_label, response
                )
                diagnostic = response["diagnostics"][0]
                assert diagnostic["code"] == "MBPF212", (
                    label, diagnostic
                )
                assert diagnostic["stage"] == "adapter.request", (
                    label, diagnostic
                )
                assert (
                    "adapter admission descriptor is unusable"
                    in diagnostic["explanation"]
                ), (label, diagnostic)
                assert err == "", (
                    label, env_label, err
                )
    finally:
        shutil.rmtree(parent, ignore_errors=True)
