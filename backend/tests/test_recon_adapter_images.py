"""Digest-pinned recon adapter packaging and catalog verification (#62)."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
HELPER_PATH = REPO_ROOT / "infrastructure" / "scripts" / "recon_adapter_images.py"
LOCK_REL = Path("tool-adapters/recon/images.lock.json")


def _load_helper():
    spec = importlib.util.spec_from_file_location("recon_adapter_images", HELPER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _copy_repo_fixture(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "tool-adapters" / "recon", root / "tool-adapters" / "recon")
    shutil.copytree(REPO_ROOT / "tools", root / "tools")
    return root


def test_committed_adapter_lock_manifests_and_workflow_are_verified():
    helper = _load_helper()
    lock = helper.load_lock(REPO_ROOT)
    assert helper.verify_lock_data(lock, REPO_ROOT) == []
    assert lock["schema_version"] == 1
    assert lock["platform"] == "linux/amd64"
    assert lock["registry"] == "ghcr.io/zeroq/metis"
    assert set(lock["tools"]) == {
        "dns.lookup",
        "http.surface",
        "httpx",
        "nmap",
        "nmap.service",
        "subdomain.discover",
        "tls.inspect",
    }
    for image_key, entry in lock["images"].items():
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", entry["digest"])
        assert entry["digest"] != "sha256:" + "0" * 64
        assert entry["repository"] == f"ghcr.io/zeroq/metis/{image_key}"
        assert entry["tag"] != "latest"
        assert entry["base_images"]
        for base_image in entry["base_images"]:
            assert re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", base_image)

    # Tool manifests reference immutable digests, never mutable tags.
    for tool_id, image_key in lock["tools"].items():
        manifest_path = next(
            path
            for path in (REPO_ROOT / "tools").glob("*.yaml")
            if re.search(rf"^id:\s*{re.escape(tool_id)}$", path.read_text(), re.MULTILINE)
        )
        manifest = manifest_path.read_text()
        image = lock["images"][image_key]
        expected = f"{image['repository']}@{image['digest']}"
        match = re.search(r"^\s*container_image:\s*(\S+)\s*$", manifest, re.MULTILINE)
        assert match is not None
        assert match.group(1) == expected
        assert "@sha256:" in match.group(1)

    render = subprocess.run(
        ["python3", str(HELPER_PATH), "render", "--check"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert render.returncode == 0, render.stderr
    verify = subprocess.run(
        ["python3", str(HELPER_PATH), "verify"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify.returncode == 0, verify.stderr

    workflow = (REPO_ROOT / ".github/workflows/recon-adapters.yml").read_text()
    for required in (
        "recon_adapter_images.py verify",
        "recon_adapter_images.py render --check",
        "recon_adapter_images.py plan",
        "docker/setup-buildx-action",
        "docker/login-action",
        "packages: write",
        "rewrite-timestamp=true",
        "--build-arg SOURCE_DATE_EPOCH=0",
        "--provenance=false",
        "type=oci",
        "type=image",
        "containerimage.digest",
        "github.event_name == 'workflow_dispatch'",
        "refs/tags/recon-adapters-v",
    ):
        assert required in workflow
    assert "OPENAI_API_KEY" not in workflow
    assert "METIS_DEFAULT" not in workflow

    build_script = (
        REPO_ROOT / "infrastructure/scripts/build-recon-tool-adapters.sh"
    ).read_text()
    assert "recon_adapter_images.py" in build_script
    assert " verify" in build_script
    assert " plan" in build_script
    assert 'SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"' in build_script
    assert '--build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH"' in build_script


def test_manifest_render_is_deterministic_and_detects_drift(tmp_path):
    helper = _load_helper()
    root = _copy_repo_fixture(tmp_path)
    original = (root / "tools" / "dns.lookup.yaml").read_text()
    drifted = original.replace(
        re.search(r"container_image:\s*(\S+)", original).group(1),
        "metis/recon-dns:1.0.0",
    )
    (root / "tools" / "dns.lookup.yaml").write_text(drifted)

    errors = helper.verify_lock_data(helper.load_lock(root), root)
    assert any("does not match the lock" in error for error in errors)
    with pytest.raises(helper.AdapterImageError):
        helper.render_manifests(root, check=True)

    changed = helper.render_manifests(root)
    assert changed == ["tools/dns.lookup.yaml"]
    assert (root / "tools" / "dns.lookup.yaml").read_text() == original
    assert helper.render_manifests(root, check=True) == []
    assert helper.verify_lock_data(helper.load_lock(root), root) == []


def test_source_manifest_base_and_secret_drift_are_rejected(tmp_path):
    helper = _load_helper()
    root = _copy_repo_fixture(tmp_path)
    adapter_dir = root / "tool-adapters" / "recon"
    lock_file = adapter_dir / "images.lock.json"

    # Source changes fail verification until a new immutable digest is recorded.
    dns_source = adapter_dir / "recon_dns.py"
    original_dns_source = dns_source.read_text()
    dns_source.write_text(original_dns_source + "\n# unreviewed source change\n")
    errors = helper.verify_lock_data(helper.load_lock(root), root)
    assert any("source_sha256 is stale" in error for error in errors)
    assert any("context_sha256 is stale" in error for error in errors)
    dns_source.write_text(original_dns_source)
    assert helper.verify_lock_data(helper.load_lock(root), root) == []

    # Recording a digest binds the digest to the current source metadata.
    new_digest = "sha256:" + "a" * 64
    helper.record_digest("recon-dns", new_digest, root)
    saved = json.loads(lock_file.read_text())
    assert saved["images"]["recon-dns"]["digest"] == new_digest
    assert helper.verify_lock_data(saved, root) == []
    with pytest.raises(helper.AdapterImageError):
        helper.record_digest("recon-dns", "sha256:not-a-digest", root)

    # Base digest changes or unpinned bases fail locked-build verification.
    dockerfile = adapter_dir / "Dockerfile.dns"
    original_dockerfile = dockerfile.read_text()
    dockerfile.write_text(
        re.sub(
            r"(FROM \S+@sha256:)([0-9a-f])",
            lambda match: match.group(1) + ("0" if match.group(2) != "0" else "1"),
            original_dockerfile,
            count=1,
        )
    )
    errors = helper.verify_lock_data(helper.load_lock(root), root)
    assert any("base_images" in error or "dockerfile_sha256" in error for error in errors)
    dockerfile.write_text(
        re.sub(r"^FROM .*$", "FROM python:3.12.11-alpine3.22", original_dockerfile, count=1, flags=re.MULTILINE)
    )
    errors = helper.verify_lock_data(helper.load_lock(root), root)
    assert any("digest-pinned" in error for error in errors)
    dockerfile.write_text(original_dockerfile)

    # Secret-looking files and baked ARG/ENV secrets are rejected.
    secret_path = adapter_dir / ".env"
    secret_path.write_text("API_KEY=do-not-bake\n")
    errors = helper.verify_lock_data(helper.load_lock(root), root)
    assert any("sensitive-looking file" in error for error in errors)
    secret_path.unlink()
    dockerfile.write_text(original_dockerfile + "\nENV API_KEY=do-not-bake\n")
    errors = helper.verify_lock_data(helper.load_lock(root), root)
    assert any("secrets must not be baked" in error for error in errors)
    dockerfile.write_text(original_dockerfile)
    assert helper.verify_lock_data(helper.load_lock(root), root) == []


def test_mirror_registry_updates_refs_without_changing_digest_or_policy(tmp_path):
    helper = _load_helper()
    root = _copy_repo_fixture(tmp_path)
    before = helper.load_lock(root)
    helper.set_registry("registry.internal/metis", root)
    after = helper.load_lock(root)
    assert after["registry"] == "registry.internal/metis"
    for image_key, old_entry in before["images"].items():
        new_entry = after["images"][image_key]
        assert new_entry["digest"] == old_entry["digest"]
        assert new_entry["tag"] == old_entry["tag"]
        assert new_entry["repository"] == f"registry.internal/metis/{image_key}"
    assert helper.verify_lock_data(after, root) == []
    for tool_id, image_key in after["tools"].items():
        manifest_path = next(
            path
            for path in (root / "tools").glob("*.yaml")
            if re.search(rf"^id:\s*{re.escape(tool_id)}$", path.read_text(), re.MULTILINE)
        )
        text = manifest_path.read_text()
        assert f"registry.internal/metis/{image_key}@{after['images'][image_key]['digest']}" in text

    # Source files, commands, and policy fields were not changed by mirroring.
    original_manifest = (REPO_ROOT / "tools" / "dns.lookup.yaml").read_text()
    mirrored_manifest = (root / "tools" / "dns.lookup.yaml").read_text()
    assert (
        mirrored_manifest.replace(
            f"registry.internal/metis/recon-dns@{after['images']['recon-dns']['digest']}",
            (
                f"{before['images']['recon-dns']['repository']}"
                f"@{before['images']['recon-dns']['digest']}"
            ),
        )
        == original_manifest
    )
