"""Consistent backup, verification, and safe restore for METIS.

A backup directory is a single recovery point containing:
  - ``metis.sqlite3``: consistent SQLite copy made with the online backup API
  - ``metis-git.bundle``: complete Git history bundle (all refs)
  - ``evidence.tar.gz``: evidence store archive (regular files only)
  - ``manifest.json``: schema version, UTC timestamp, SHA-256 checksums

All Git operations use argument arrays without a shell. Restore verifies the
backup first, stages into a sibling temporary directory, rejects unsafe archive
members, and only then replaces the destination.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent

DB_FILENAME = "metis.sqlite3"
GIT_BUNDLE_FILENAME = "metis-git.bundle"
EVIDENCE_ARCHIVE_FILENAME = "evidence.tar.gz"
MANIFEST_FILENAME = "manifest.json"
REQUIRED_FILES = (DB_FILENAME, GIT_BUNDLE_FILENAME, EVIDENCE_ARCHIVE_FILENAME)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sqlite_integrity_ok(path: Path) -> bool:
    try:
        uri = f"file:{path}?mode=ro"
        with sqlite3.connect(uri, uri=True) as conn:
            result = conn.execute("PRAGMA integrity_check;").fetchone()
        return bool(result and result[0] == "ok")
    except sqlite3.Error:
        return False


def _backup_sqlite(db_path: Path, destination: Path) -> None:
    with sqlite3.connect(str(db_path), timeout=20) as source:
        with sqlite3.connect(str(destination), timeout=20) as target:
            source.backup(target)
    if not _sqlite_integrity_ok(destination):
        raise RuntimeError("SQLite backup failed integrity_check.")


def _backup_git(git_repo_path: Path, destination: Path) -> None:
    result = subprocess.run(
        ["git", "-C", str(git_repo_path), "bundle", "create", str(destination), "--all"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("Git bundle creation failed.")
    with tempfile.TemporaryDirectory(prefix="metis-bundle-verify-") as verify_dir:
        init = subprocess.run(
            ["git", "init", "-q", str(verify_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if init.returncode != 0:
            raise RuntimeError("Git bundle verification setup failed.")
        verify = subprocess.run(
            ["git", "-C", verify_dir, "bundle", "verify", str(destination)],
            capture_output=True,
            text=True,
            check=False,
        )
        if verify.returncode != 0:
            raise RuntimeError("Git bundle verification failed.")


def _backup_evidence(evidence_dir: Path, destination: Path) -> None:
    with tarfile.open(str(destination), "w:gz") as archive:
        for root, dirs, files in os.walk(str(evidence_dir), followlinks=False):
            dirs.sort()
            root_path = Path(root)
            for filename in sorted(files):
                file_path = root_path / filename
                if file_path.is_symlink() or not file_path.is_file():
                    continue
                relative = file_path.relative_to(evidence_dir).as_posix()
                parts = PurePosixPath(relative).parts
                if not parts or ".." in parts or relative.startswith("/"):
                    continue
                info = archive.gettarinfo(str(file_path), arcname=relative)
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                with open(file_path, "rb") as content:
                    archive.addfile(info, content)


def _write_manifest(backup_dir: Path, created_at: datetime) -> Path:
    checksums = {}
    for name in sorted(REQUIRED_FILES):
        path = backup_dir / name
        if not path.is_file():
            raise RuntimeError(f"Missing backup component: {name}")
        checksums[name] = _sha256_file(path)
    manifest = {
        "schema_version": 1,
        "created_at": created_at.astimezone(UTC).isoformat(),
        "checksums": checksums,
    }
    manifest_path = backup_dir / MANIFEST_FILENAME
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest_path


def _validate_tar_members(archive: tarfile.TarFile) -> list[tarfile.TarInfo]:
    members = archive.getmembers()
    safe: list[tarfile.TarInfo] = []
    for member in members:
        name = member.name
        path = PurePosixPath(name)
        if (
            not name
            or name.startswith("/")
            or "\\" in name
            or ".." in path.parts
            or not (member.isfile() or member.isdir())
            or member.issym()
            or member.islnk()
        ):
            raise RuntimeError("Evidence archive contains an unsafe member.")
        safe.append(member)
    return safe


def _validate_tar_archive(archive_path: Path) -> None:
    try:
        with tarfile.open(str(archive_path), "r:gz") as archive:
            members = _validate_tar_members(archive)
            for member in members:
                if member.isfile():
                    handle = archive.extractfile(member)
                    if handle is None:
                        raise RuntimeError("Evidence archive member is unreadable.")
                    with handle:
                        while handle.read(1024 * 1024):
                            pass
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise RuntimeError("Evidence archive is corrupt.") from exc


def verify_backup(backup_path: Path) -> dict:
    """Verify manifest, checksums, SQLite integrity, Git bundle, and evidence archive."""
    backup_path = Path(backup_path)
    manifest_path = backup_path / MANIFEST_FILENAME
    if not manifest_path.is_file():
        return {
            "valid": False,
            "schema_version": 0,
            "created_at": None,
            "reason": "manifest.json not found",
            "checksums": {},
        }
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {
            "valid": False,
            "schema_version": 0,
            "created_at": None,
            "reason": "manifest.json is not valid JSON",
            "checksums": {},
        }
    if not isinstance(manifest, dict):
        return {
            "valid": False,
            "schema_version": 0,
            "created_at": None,
            "reason": "manifest.json must be an object",
            "checksums": {},
        }
    schema_version = manifest.get("schema_version", 0)
    created_at = manifest.get("created_at")
    stored_checksums = manifest.get("checksums")
    base = {
        "schema_version": schema_version if isinstance(schema_version, int) else 0,
        "created_at": created_at if isinstance(created_at, str) else None,
        "checksums": {},
    }
    if base["schema_version"] != 1:
        return {**base, "valid": False, "reason": "Unsupported manifest schema_version"}
    if not isinstance(stored_checksums, dict):
        return {**base, "valid": False, "reason": "Manifest checksums must be an object"}

    computed: dict[str, str] = {}
    for name in REQUIRED_FILES:
        expected = stored_checksums.get(name)
        if not isinstance(expected, str) or len(expected) != 64:
            return {
                **base,
                "valid": False,
                "reason": f"Missing or invalid checksum for {name}",
                "checksums": computed,
            }
        file_path = backup_path / name
        if not file_path.is_file():
            return {
                **base,
                "valid": False,
                "reason": f"Missing backup component: {name}",
                "checksums": computed,
            }
        actual = _sha256_file(file_path)
        computed[name] = actual
        if actual != expected:
            return {
                **base,
                "valid": False,
                "reason": f"Checksum mismatch for {name}",
                "checksums": computed,
            }

    if not _sqlite_integrity_ok(backup_path / DB_FILENAME):
        return {
            **base,
            "valid": False,
            "reason": "SQLite integrity check failed",
            "checksums": computed,
        }

    with tempfile.TemporaryDirectory(prefix="metis-bundle-verify-") as verify_dir:
        init = subprocess.run(
            ["git", "init", "-q", verify_dir], capture_output=True, check=False
        )
        verify = (
            subprocess.run(
                [
                    "git",
                    "-C",
                    verify_dir,
                    "bundle",
                    "verify",
                    str(backup_path / GIT_BUNDLE_FILENAME),
                ],
                capture_output=True,
                check=False,
            )
            if init.returncode == 0
            else init
        )
        if verify.returncode != 0:
            return {
                **base,
                "valid": False,
                "reason": "Git bundle verification failed",
                "checksums": computed,
            }

    try:
        _validate_tar_archive(backup_path / EVIDENCE_ARCHIVE_FILENAME)
    except RuntimeError:
        return {
            **base,
            "valid": False,
            "reason": "Evidence archive is invalid or contains unsafe members",
            "checksums": computed,
        }

    return {**base, "valid": True, "reason": None, "checksums": computed}


def restore_backup(
    backup_path: Path,
    *,
    target_dir: Path | None = None,
    force: bool = False,
) -> dict:
    """Verify and restore a backup into a staging target directory.

    Restored layout under ``target_dir``: ``metis.sqlite3``, ``evidence/``,
    ``git/`` (a working clone of the bundled repository), and ``manifest.json``.
    The destination is replaced only after the full staged restore succeeds.
    """
    backup_path = Path(backup_path).resolve()
    verification = verify_backup(backup_path)
    if not verification["valid"]:
        raise RuntimeError(
            f"Backup integrity verification failed: {verification['reason']}"
        )
    if target_dir is None:
        target_dir = REPO_ROOT / "var" / "restored"
    target_dir = Path(target_dir).resolve()
    if target_dir.exists():
        if not target_dir.is_dir():
            raise FileExistsError(f"Restore target is not a directory: {target_dir}")
        if any(target_dir.iterdir()) and not force:
            raise FileExistsError(
                f"Restore target already exists and is not empty: {target_dir}"
            )

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = target_dir.parent / f".{target_dir.name}.restore-{uuid.uuid4().hex}"
    staging.mkdir(parents=True, exist_ok=False)
    try:
        shutil.copy2(backup_path / DB_FILENAME, staging / DB_FILENAME)
        if not _sqlite_integrity_ok(staging / DB_FILENAME):
            raise RuntimeError("Restored SQLite integrity check failed.")

        evidence_dir = staging / "evidence"
        evidence_dir.mkdir()
        with tarfile.open(
            str(backup_path / EVIDENCE_ARCHIVE_FILENAME), "r:gz"
        ) as archive:
            members = _validate_tar_members(archive)
            archive.extractall(
                path=evidence_dir, members=members, filter="data"
            )

        git_dir = staging / "git"
        clone = subprocess.run(
            [
                "git",
                "clone",
                "-q",
                str(backup_path / GIT_BUNDLE_FILENAME),
                str(git_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if clone.returncode != 0:
            raise RuntimeError("Git bundle restore failed.")

        shutil.copy2(backup_path / MANIFEST_FILENAME, staging / MANIFEST_FILENAME)

        if target_dir.exists():
            if target_dir.is_dir():
                shutil.rmtree(target_dir)
            else:
                target_dir.unlink()
        os.replace(staging, target_dir)
        staging = None  # type: ignore[assignment]
    finally:
        if staging is not None and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    return {
        "status": "ok",
        "backup_path": str(backup_path),
        "target_dir": str(target_dir),
        "message": "Restore completed and integrity verified",
        "restored": {
            "database": str(target_dir / DB_FILENAME),
            "evidence_dir": str(target_dir / "evidence"),
            "git_dir": str(target_dir / "git"),
        },
    }


def _resolve_settings_paths(
    *,
    git_repo_path: Path | None,
    evidence_dir: Path | None,
    db_path: Path | None,
) -> tuple[Path, Path, Path]:
    from django.conf import settings

    if git_repo_path is None:
        git_repo_path = Path(
            getattr(settings, "METIS_GIT_REPO_PATH", REPO_ROOT)
        ).resolve()
    if evidence_dir is None:
        evidence_dir = Path(
            getattr(
                settings, "METIS_EVIDENCE_DIR", REPO_ROOT / "var" / "evidence"
            )
        ).resolve()
    if db_path is None:
        configured = getattr(settings, "METIS_DB_PATH", None)
        if configured is None:
            configured = settings.DATABASES["default"]["NAME"]
        db_path = Path(configured).resolve()
    return Path(db_path).resolve(), Path(git_repo_path).resolve(), Path(evidence_dir).resolve()


def create_backup(
    target_dir: Path | None = None,
    *,
    git_repo_path: Path | None = None,
    evidence_dir: Path | None = None,
    db_path: Path | None = None,
    force: bool = False,
) -> dict:
    """Create a verified backup recovery point from SQLite, Git, and evidence."""
    db_path, git_repo_path, evidence_dir = _resolve_settings_paths(
        git_repo_path=git_repo_path,
        evidence_dir=evidence_dir,
        db_path=db_path,
    )
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    if not (git_repo_path / ".git").exists():
        raise FileNotFoundError(f"Git repository not found: {git_repo_path}")
    if not evidence_dir.is_dir():
        raise FileNotFoundError(f"Evidence directory not found: {evidence_dir}")

    if target_dir is None:
        target_dir = REPO_ROOT / "var" / "backups"
    target_dir = Path(target_dir).resolve()
    if target_dir.exists():
        if not target_dir.is_dir():
            raise FileExistsError(f"Backup target is not a directory: {target_dir}")
        if any(target_dir.iterdir()) and not force:
            raise FileExistsError(
                f"Backup target already exists and is not empty: {target_dir}. "
                "Use force to overwrite."
            )

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = target_dir.parent / f".{target_dir.name}.backup-{uuid.uuid4().hex}"
    staging.mkdir(parents=True, exist_ok=False)
    created_at = datetime.now(UTC)
    try:
        _backup_sqlite(db_path, staging / DB_FILENAME)
        _backup_git(git_repo_path, staging / GIT_BUNDLE_FILENAME)
        _backup_evidence(evidence_dir, staging / EVIDENCE_ARCHIVE_FILENAME)
        _write_manifest(staging, created_at)
        verification = verify_backup(staging)
        if not verification["valid"]:
            raise RuntimeError(
                f"Backup self-verification failed: {verification['reason']}"
            )
        if target_dir.exists():
            if target_dir.is_dir():
                shutil.rmtree(target_dir)
            else:
                target_dir.unlink()
        os.replace(staging, target_dir)
        staging = None  # type: ignore[assignment]
    finally:
        if staging is not None and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    return {
        "status": "ok",
        "path": str(target_dir),
        "manifest_path": str(target_dir / MANIFEST_FILENAME),
        "message": "Backup created and integrity verified",
        "checks": {
            "database": True,
            "git_repo": True,
            "evidence_dir": True,
        },
    }
