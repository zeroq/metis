#!/usr/bin/env python3
"""Verify, render, and record metadata for digest-pinned recon adapter images.

The lock file under ``tool-adapters/recon/images.lock.json`` is the source of
truth for adapter image versions, immutable OCI digests, locked base digests,
and hashes of every file copied into each image. Tool manifests in ``tools/``
render their ``container_image`` from that lock so deployments cannot drift to
mutable tags or untracked source.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
ADAPTER_DIR_REL = Path("tool-adapters/recon")
LOCK_PATH_REL = ADAPTER_DIR_REL / "images.lock.json"
TOOLS_DIR_REL = Path("tools")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
REGISTRY_RE = re.compile(r"^[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._-]+)+$")
FROM_RE = re.compile(r"^FROM\s+(\S+)(?:\s+AS\s+\S+)?\s*$", re.IGNORECASE)
COPY_RE = re.compile(r"^COPY\s+(.+)$", re.IGNORECASE)
PINNED_BASE_RE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
PINNED_IMAGE_RE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
MANIFEST_ID_RE = re.compile(r"^id:\s*([a-z0-9][a-z0-9._-]{1,63})\s*$", re.MULTILINE)
MANIFEST_ISOLATION_RE = re.compile(r"^\s+isolation:\s*([A-Za-z0-9_-]+)\s*$", re.MULTILINE)
MANIFEST_IMAGE_RE = re.compile(r"^(\s*container_image:\s*).*$", re.MULTILINE)
SENSITIVE_NAME_FRAGMENTS = (
    ".env",
    "credential",
    "id_rsa",
    "id_ed25519",
    "private",
    "secret",
)
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".sqlite3", ".db")
SENSITIVE_ENV_RE = re.compile(
    r"^\s*(?:ARG|ENV)\s+.*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)",
    re.IGNORECASE,
)


class AdapterImageError(Exception):
    """Raised when adapter image metadata or manifests are inconsistent."""


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def lock_path(root: Path) -> Path:
    return root / LOCK_PATH_REL


def load_lock(root: Path = REPO_ROOT) -> dict[str, Any]:
    path = lock_path(root)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise AdapterImageError(f"Missing adapter image lock file: {LOCK_PATH_REL}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise AdapterImageError(f"Could not read adapter image lock file: {exc}") from exc
    if not isinstance(data, dict):
        raise AdapterImageError("Adapter image lock file must contain a JSON object.")
    return data


def write_lock(data: dict[str, Any], root: Path = REPO_ROOT) -> None:
    path = lock_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def pinned_ref(entry: dict[str, Any]) -> str:
    return f"{entry['repository']}@{entry['digest']}"


def _dockerfile_text(dockerfile: Path) -> str:
    try:
        return dockerfile.read_text(encoding="utf-8")
    except OSError as exc:
        raise AdapterImageError(f"Could not read Dockerfile {dockerfile}: {exc}") from exc


def parse_dockerfile_from_refs(text: str, dockerfile_name: str) -> list[str]:
    refs: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = FROM_RE.match(stripped)
        if match:
            ref = match.group(1)
            if not PINNED_BASE_RE.fullmatch(ref):
                raise AdapterImageError(
                    f"{dockerfile_name}: FROM base image must be digest-pinned: {ref}"
                )
            refs.append(ref)
    if not refs:
        raise AdapterImageError(f"{dockerfile_name}: no FROM instruction found.")
    return refs


def _copy_sources(text: str, dockerfile_name: str) -> list[str]:
    sources: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        match = COPY_RE.match(stripped)
        if not match:
            continue
        try:
            parts = shlex.split(match.group(1))
        except ValueError as exc:
            raise AdapterImageError(f"{dockerfile_name}: invalid COPY line: {exc}") from exc
        if any(part.startswith("--from") for part in parts):
            raise AdapterImageError(
                f"{dockerfile_name}: multi-stage COPY --from is not supported by the lock verifier."
            )
        parts = [part for part in parts if not part.startswith("--")]
        if len(parts) < 2:
            raise AdapterImageError(f"{dockerfile_name}: COPY needs a source and destination.")
        sources.extend(parts[:-1])
    return sources


def compute_image_metadata(
    image_key: str, entry: dict[str, Any], root: Path = REPO_ROOT
) -> dict[str, Any]:
    context_dir = root / ADAPTER_DIR_REL
    dockerfile_rel = entry.get("dockerfile", "")
    if not isinstance(dockerfile_rel, str) or not dockerfile_rel:
        raise AdapterImageError(f"{image_key}: dockerfile is required.")
    dockerfile_path = (context_dir / dockerfile_rel).resolve()
    try:
        dockerfile_path.relative_to(context_dir.resolve())
    except ValueError as exc:
        raise AdapterImageError(f"{image_key}: Dockerfile escapes adapter context.") from exc
    if not dockerfile_path.is_file():
        raise AdapterImageError(f"{image_key}: Dockerfile not found: {dockerfile_rel}")

    text = _dockerfile_text(dockerfile_path)
    base_images = parse_dockerfile_from_refs(text, dockerfile_rel)
    for line in text.splitlines():
        if SENSITIVE_ENV_RE.match(line.strip()):
            raise AdapterImageError(
                f"{dockerfile_rel}: secrets must not be baked into Dockerfile ARG/ENV values."
            )

    source_paths: set[str] = set()
    for source in _copy_sources(text, dockerfile_rel):
        normalized = Path(source)
        if normalized.is_absolute() or ".." in normalized.parts:
            raise AdapterImageError(f"{dockerfile_rel}: COPY source escapes context: {source}")
        candidate = (context_dir / normalized).resolve()
        try:
            candidate.relative_to(context_dir.resolve())
        except ValueError as exc:
            raise AdapterImageError(
                f"{dockerfile_rel}: COPY source escapes context: {source}"
            ) from exc
        if candidate.is_dir():
            for child in sorted(candidate.rglob("*")):
                if child.is_file():
                    source_paths.add(child.relative_to(context_dir.resolve()).as_posix())
        elif candidate.is_file():
            source_paths.add(candidate.relative_to(context_dir.resolve()).as_posix())
        else:
            raise AdapterImageError(f"{dockerfile_rel}: COPY source not found: {source}")

    source_hashes = {
        rel: sha256_file(context_dir / rel) for rel in sorted(source_paths)
    }
    dockerfile_sha = sha256_bytes(text.encode("utf-8"))
    context_hash = sha256_bytes(
        canonical_json(
            {
                "dockerfile_sha256": dockerfile_sha,
                "source_sha256": source_hashes,
            }
        )
    )
    return {
        "base_images": base_images,
        "dockerfile_sha256": dockerfile_sha,
        "source_sha256": source_hashes,
        "context_sha256": context_hash,
    }


def _load_manifest_summaries(root: Path) -> dict[str, dict[str, Any]]:
    tools_dir = root / TOOLS_DIR_REL
    if not tools_dir.is_dir():
        raise AdapterImageError("Missing tools directory.")
    summaries: dict[str, dict[str, Any]] = {}
    for path in sorted(tools_dir.glob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        id_match = MANIFEST_ID_RE.search(text)
        if not id_match:
            raise AdapterImageError(f"{path.relative_to(root)}: missing scalar id field.")
        tool_id = id_match.group(1)
        if tool_id in summaries:
            raise AdapterImageError(f"Duplicate tool manifest id: {tool_id}")
        isolation_match = MANIFEST_ISOLATION_RE.search(text)
        image_match = MANIFEST_IMAGE_RE.search(text)
        summaries[tool_id] = {
            "path": path,
            "relative_path": path.relative_to(root).as_posix(),
            "isolation": isolation_match.group(1) if isolation_match else None,
            "container_image_match": image_match,
            "text": text,
        }
    return summaries


def _check_context_hygiene(root: Path) -> list[str]:
    errors: list[str] = []
    context_dir = root / ADAPTER_DIR_REL
    for path in sorted(context_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(context_dir).as_posix()
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            continue
        lower = path.name.lower()
        if (
            any(fragment in lower for fragment in SENSITIVE_NAME_FRAGMENTS)
            or lower.endswith(SENSITIVE_SUFFIXES)
        ):
            errors.append(
                f"{ADAPTER_DIR_REL / rel}: sensitive-looking file must not be in adapter context."
            )
    dockerignore = context_dir / ".dockerignore"
    if not dockerignore.is_file():
        errors.append(f"Missing {ADAPTER_DIR_REL / '.dockerignore'}.")
    else:
        ignored = {
            line.strip()
            for line in dockerignore.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for required in ("__pycache__/", ".env", "*.pem", "*.key", "*.sqlite3"):
            if required not in ignored:
                errors.append(
                    f"{ADAPTER_DIR_REL / '.dockerignore'} must ignore '{required}'."
                )
    return errors


def verify_lock_data(data: dict[str, Any], root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    if data.get("schema_version") != 1:
        errors.append("Adapter image lock schema_version must be 1.")
    registry = data.get("registry")
    if not isinstance(registry, str) or not REGISTRY_RE.fullmatch(registry):
        errors.append("Adapter image lock registry is missing or invalid.")
        registry = ""
    platform = data.get("platform")
    if not isinstance(platform, str) or not re.fullmatch(r"linux/(?:amd64|arm64)", platform):
        errors.append("Adapter image lock platform must be linux/amd64 or linux/arm64.")
    images = data.get("images")
    if not isinstance(images, dict) or not images:
        errors.append("Adapter image lock must contain a non-empty images mapping.")
        images = {}
    tools = data.get("tools")
    if not isinstance(tools, dict) or not tools:
        errors.append("Adapter image lock must contain a non-empty tools mapping.")
        tools = {}

    required_fields = (
        "repository",
        "tag",
        "digest",
        "dockerfile",
        "base_images",
        "dockerfile_sha256",
        "source_sha256",
        "context_sha256",
    )
    referenced_images: set[str] = set()
    for image_key in sorted(images):
        entry = images[image_key]
        if not isinstance(entry, dict):
            errors.append(f"Image '{image_key}' lock entry must be an object.")
            continue
        missing = [field for field in required_fields if field not in entry]
        if missing:
            errors.append(f"Image '{image_key}' missing lock fields: {', '.join(missing)}.")
            continue
        repository = entry["repository"]
        tag = entry["tag"]
        digest = entry["digest"]
        if not isinstance(repository, str) or repository != f"{registry}/{image_key}":
            errors.append(
                f"Image '{image_key}' repository must be '{registry}/{image_key}'."
            )
        if not isinstance(tag, str) or not TAG_RE.fullmatch(tag):
            errors.append(f"Image '{image_key}' has invalid version tag '{tag}'.")
        if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
            errors.append(
                f"Image '{image_key}' digest must be an immutable sha256:<64 hex> value."
            )
        ref = f"{repository}@{digest}"
        if not PINNED_IMAGE_RE.fullmatch(ref):
            errors.append(f"Image '{image_key}' pinned reference is invalid: {ref}")
        if isinstance(tag, str) and tag == "latest":
            errors.append(f"Image '{image_key}' must not use the mutable latest tag.")

        try:
            computed = compute_image_metadata(image_key, entry, root)
        except AdapterImageError as exc:
            errors.append(str(exc))
            continue
        expected_fields = {
            "base_images": computed["base_images"],
            "dockerfile_sha256": computed["dockerfile_sha256"],
            "source_sha256": computed["source_sha256"],
            "context_sha256": computed["context_sha256"],
        }
        for field, expected in expected_fields.items():
            if entry.get(field) != expected:
                errors.append(
                    f"Image '{image_key}' {field} is stale. A source/Dockerfile change requires "
                    "publishing a new image version and recording its immutable digest with "
                    "'recon_adapter_images.py record-digest'."
                )

    try:
        manifests = _load_manifest_summaries(root)
    except AdapterImageError as exc:
        errors.append(str(exc))
        manifests = {}

    for tool_id, image_key in sorted(tools.items()):
        if not isinstance(image_key, str) or image_key not in images:
            errors.append(f"Tool '{tool_id}' references unknown image '{image_key}'.")
            continue
        referenced_images.add(image_key)
        manifest = manifests.get(tool_id)
        if manifest is None:
            errors.append(f"Tool manifest for '{tool_id}' does not exist under tools/.")
            continue
        if manifest["isolation"] != "docker":
            errors.append(f"Tool '{tool_id}' is mapped to a container image but is not docker-isolated.")
        match = manifest["container_image_match"]
        if match is None:
            errors.append(f"Tool '{tool_id}' has no container_image field.")
            continue
        expected_ref = pinned_ref(images[image_key])
        actual_ref = re.sub(r"^\s*container_image:\s*", "", match.group(0)).strip()
        if actual_ref != expected_ref:
            errors.append(
                f"Tool '{tool_id}' container_image does not match the lock; expected {expected_ref}, "
                f"found {actual_ref}. Run 'recon_adapter_images.py render'."
            )

    for image_key in sorted(set(images) - referenced_images):
        errors.append(f"Image '{image_key}' is not referenced by any tool manifest mapping.")
    for tool_id, manifest in sorted(manifests.items()):
        if manifest["isolation"] == "docker" and tool_id not in tools:
            errors.append(
                f"Docker-isolated tool '{tool_id}' is missing from the adapter image lock tools mapping."
            )

    errors.extend(_check_context_hygiene(root))
    return errors


def verify(root: Path = REPO_ROOT) -> None:
    errors = verify_lock_data(load_lock(root), root)
    if errors:
        raise AdapterImageError("\n".join(errors))


def render_manifests(root: Path = REPO_ROOT, *, check: bool = False) -> list[str]:
    data = load_lock(root)
    images = data.get("images")
    tools = data.get("tools")
    if not isinstance(images, dict) or not isinstance(tools, dict):
        raise AdapterImageError("Adapter image lock images/tools mappings are missing.")
    manifests = _load_manifest_summaries(root)
    changed: list[str] = []
    pending: list[tuple[Path, str]] = []
    for tool_id, image_key in sorted(tools.items()):
        if image_key not in images:
            raise AdapterImageError(f"Tool '{tool_id}' references unknown image '{image_key}'.")
        manifest = manifests.get(tool_id)
        if manifest is None:
            raise AdapterImageError(f"Tool manifest for '{tool_id}' does not exist under tools/.")
        match = manifest["container_image_match"]
        if match is None:
            raise AdapterImageError(f"Tool '{tool_id}' has no container_image field.")
        expected_ref = pinned_ref(images[image_key])
        new_text = MANIFEST_IMAGE_RE.sub(
            lambda m, ref=expected_ref: f"{m.group(1)}{ref}",
            manifest["text"],
            count=1,
        )
        if new_text != manifest["text"]:
            changed.append(manifest["relative_path"])
            pending.append((manifest["path"], new_text))
    if check and changed:
        raise AdapterImageError(
            "Tool manifests are not rendered from the image lock: " + ", ".join(changed)
        )
    if not check:
        for path, text in pending:
            path.write_text(text, encoding="utf-8")
    return changed


def record_digest(image_key: str, digest: str, root: Path = REPO_ROOT) -> dict[str, Any]:
    if not DIGEST_RE.fullmatch(digest):
        raise AdapterImageError(f"Invalid image digest '{digest}'; expected sha256:<64 hex>.")
    data = load_lock(root)
    images = data.get("images")
    if not isinstance(images, dict) or image_key not in images:
        raise AdapterImageError(f"Unknown adapter image '{image_key}'.")
    entry = images[image_key]
    if not isinstance(entry, dict):
        raise AdapterImageError(f"Image '{image_key}' lock entry must be an object.")
    entry["digest"] = digest
    entry.update(compute_image_metadata(image_key, entry, root))
    write_lock(data, root)
    render_manifests(root)
    verify(root)
    return data


def set_registry(registry: str, root: Path = REPO_ROOT) -> dict[str, Any]:
    if not REGISTRY_RE.fullmatch(registry):
        raise AdapterImageError(f"Invalid registry/repository prefix: {registry}")
    data = load_lock(root)
    images = data.get("images")
    if not isinstance(images, dict):
        raise AdapterImageError("Adapter image lock images mapping is missing.")
    data["registry"] = registry
    for image_key, entry in images.items():
        if not isinstance(entry, dict):
            raise AdapterImageError(f"Image '{image_key}' lock entry must be an object.")
        entry["repository"] = f"{registry}/{image_key}"
    write_lock(data, root)
    render_manifests(root)
    verify(root)
    return data


def plan_rows(root: Path = REPO_ROOT) -> list[tuple[str, str, str, str, str, str]]:
    verify(root)
    data = load_lock(root)
    platform = data["platform"]
    rows: list[tuple[str, str, str, str, str, str]] = []
    for image_key in sorted(data["images"]):
        entry = data["images"][image_key]
        rows.append(
            (
                platform,
                image_key,
                entry["dockerfile"],
                entry["repository"],
                entry["tag"],
                pinned_ref(entry),
            )
        )
    return rows


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("verify", help="Verify lock, source hashes, base digests, and manifests.")

    render_parser = subparsers.add_parser("render", help="Render tool manifests from the lock.")
    render_parser.add_argument(
        "--check", action="store_true", help="Fail instead of writing if manifests differ."
    )

    record_parser = subparsers.add_parser(
        "record-digest", help="Record a published image digest and render manifests."
    )
    record_parser.add_argument("image")
    record_parser.add_argument("digest")

    registry_parser = subparsers.add_parser(
        "set-registry",
        help="Point lock repositories at a mirror registry while preserving digests/tags.",
    )
    registry_parser.add_argument("registry")

    subparsers.add_parser(
        "plan", help="Print tab-separated build matrix rows from the verified lock."
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "verify":
            verify()
            print("Recon adapter image lock and manifests verified.")
        elif args.command == "render":
            changed = render_manifests(check=args.check)
            if args.check:
                print("Recon adapter tool manifests are rendered from the image lock.")
            elif changed:
                print("Rendered tool manifests: " + ", ".join(changed))
            else:
                print("Recon adapter tool manifests already match the image lock.")
        elif args.command == "record-digest":
            record_digest(args.image, args.digest)
            print(f"Recorded {args.image}@{args.digest} and verified manifests.")
        elif args.command == "set-registry":
            set_registry(args.registry)
            print(f"Updated adapter image registry to {args.registry} and verified manifests.")
        elif args.command == "plan":
            for row in plan_rows():
                print("\t".join(row))
        else:  # pragma: no cover - argparse prevents this
            raise AdapterImageError(f"Unknown command: {args.command}")
    except AdapterImageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
