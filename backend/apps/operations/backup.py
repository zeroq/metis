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
import re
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
ENCRYPTED_ARCHIVE_SUFFIX = ".tar.gz.enc"
CHECKSUM_SUFFIX = ".sha256"
_ENCRYPTION_ITERATIONS = "200000"
_TIMESTAMPED_ENTRY_RE = re.compile(r"^\d{8}T\d{6}Z(?:$|[._-])")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_head(repo_path: Path) -> str | None:
    """Return the repository HEAD commit, or None for an empty repository."""
    result = subprocess.run(
        ["git", "-C", str(repo_path), "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    value = result.stdout.strip()
    return value or None


def _sqlite_foreign_key_check_ok(path: Path) -> bool:
    try:
        uri = f"file:{path}?mode=ro"
        with sqlite3.connect(uri, uri=True) as conn:
            rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
        return not rows
    except sqlite3.Error:
        return False


def _sha256_stream(path: Path) -> str:
    return _sha256_file(path)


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


def _write_manifest(
    backup_dir: Path, created_at: datetime, *, git_head: str | None = None
) -> Path:
    checksums = {}
    for name in sorted(REQUIRED_FILES):
        path = backup_dir / name
        if not path.is_file():
            raise RuntimeError(f"Missing backup component: {name}")
        checksums[name] = _sha256_file(path)
    manifest = {
        "schema_version": 1,
        "created_at": created_at.astimezone(UTC).isoformat(),
        "git_head": git_head,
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
    git_head = manifest.get("git_head")
    if git_head is not None and not isinstance(git_head, str):
        return {**base, "valid": False, "reason": "Manifest git_head must be a string or null"}
    base["git_head"] = git_head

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
        _write_manifest(staging, created_at, git_head=_git_head(git_repo_path))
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


def _validate_key_file(key_file: Path) -> Path:
    key_file = Path(key_file).resolve()
    if not key_file.is_file():
        raise RuntimeError("Encryption key file was not found.")
    if key_file.stat().st_size == 0:
        raise RuntimeError("Encryption key file is empty.")
    return key_file


def _archive_backup_directory(backup_dir: Path, destination: Path) -> None:
    with tarfile.open(str(destination), "w:gz") as archive:
        for path in sorted(backup_dir.iterdir()):
            if path.is_symlink() or not path.is_file():
                continue
            info = archive.gettarinfo(str(path), arcname=path.name)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            with open(path, "rb") as content:
                archive.addfile(info, content)


def _openssl_encrypt(
    source: Path, destination: Path, key_file: Path
) -> None:
    result = subprocess.run(
        [
            "openssl",
            "enc",
            "-aes-256-cbc",
            "-salt",
            "-pbkdf2",
            "-iter",
            _ENCRYPTION_ITERATIONS,
            "-md",
            "sha256",
            "-pass",
            f"file:{key_file}",
            "-in",
            str(source),
            "-out",
            str(destination),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("Backup encryption failed.")


def _openssl_decrypt(
    source: Path, destination: Path, key_file: Path
) -> None:
    result = subprocess.run(
        [
            "openssl",
            "enc",
            "-d",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            _ENCRYPTION_ITERATIONS,
            "-md",
            "sha256",
            "-pass",
            f"file:{key_file}",
            "-in",
            str(source),
            "-out",
            str(destination),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "Encrypted backup decryption failed (wrong key or corrupt archive)."
        )


def _verify_encrypted_checksum(encrypted_path: Path) -> str:
    sidecar = encrypted_path.with_name(encrypted_path.name + CHECKSUM_SUFFIX)
    if not sidecar.is_file():
        raise RuntimeError("Encrypted backup checksum file is missing.")
    tokens = sidecar.read_text(encoding="utf-8").strip().split()
    if not tokens or len(tokens[0]) != 64:
        raise RuntimeError("Encrypted backup checksum file is invalid.")
    expected = tokens[0].lower()
    actual = _sha256_file(encrypted_path)
    if actual != expected:
        raise RuntimeError("Encrypted backup checksum mismatch.")
    return actual


def encrypt_backup(
    backup_dir: Path,
    key_file: Path,
    *,
    output_path: Path | None = None,
) -> dict:
    """Encrypt a verified backup directory into an authenticated archive.

    Uses OpenSSL AES-256-CBC with PBKDF2-SHA256 and writes a SHA-256 sidecar.
    The key is supplied separately via ``key_file`` and is never logged or
    included in the archive.
    """
    backup_dir = Path(backup_dir).resolve()
    verification = verify_backup(backup_dir)
    if not verification["valid"]:
        raise RuntimeError(
            f"Backup integrity verification failed: {verification['reason']}"
        )
    key_path = _validate_key_file(key_file)
    if output_path is None:
        output = backup_dir.parent / f"{backup_dir.name}{ENCRYPTED_ARCHIVE_SUFFIX}"
    else:
        output = Path(output_path).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)

    temp_dir = Path(tempfile.mkdtemp(prefix=".metis-encrypt-", dir=output.parent))
    try:
        archive_path = temp_dir / "backup.tar.gz"
        encrypted_tmp = temp_dir / "backup.enc"
        _archive_backup_directory(backup_dir, archive_path)
        _openssl_encrypt(archive_path, encrypted_tmp, key_path)
        if output.exists():
            output.unlink()
        os.replace(encrypted_tmp, output)
        digest = _sha256_file(output)
        sidecar = output.with_name(output.name + CHECKSUM_SUFFIX)
        sidecar.write_text(f"{digest}  {output.name}\n", encoding="utf-8")
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

    return {
        "status": "ok",
        "encrypted_path": str(output),
        "checksum_path": str(output.with_name(output.name + CHECKSUM_SUFFIX)),
        "sha256": digest,
        "encryption": "aes-256-cbc-pbkdf2-sha256",
    }


def decrypt_backup(
    encrypted_path: Path,
    key_file: Path,
    output_dir: Path,
    *,
    force: bool = False,
) -> dict:
    """Verify and decrypt an encrypted backup archive into ``output_dir``."""
    encrypted_path = Path(encrypted_path).resolve()
    if not encrypted_path.is_file():
        raise FileNotFoundError(f"Encrypted backup not found: {encrypted_path}")
    key_path = _validate_key_file(key_file)
    _verify_encrypted_checksum(encrypted_path)
    output_dir = Path(output_dir).resolve()
    if output_dir.exists():
        if not output_dir.is_dir():
            raise FileExistsError(f"Restore target is not a directory: {output_dir}")
        if any(output_dir.iterdir()) and not force:
            raise FileExistsError(
                f"Restore target already exists and is not empty: {output_dir}"
            )
    output_dir.parent.mkdir(parents=True, exist_ok=True)

    temp_dir = Path(tempfile.mkdtemp(prefix=".metis-decrypt-", dir=output_dir.parent))
    staging = temp_dir / "decrypted"
    staging.mkdir()
    try:
        archive_path = temp_dir / "backup.tar.gz"
        _openssl_decrypt(encrypted_path, archive_path, key_path)
        try:
            with tarfile.open(str(archive_path), "r:gz") as archive:
                members = _validate_tar_members(archive)
                archive.extractall(path=staging, members=members, filter="data")
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise RuntimeError("Decrypted backup archive is corrupt.") from exc
        verification = verify_backup(staging)
        if not verification["valid"]:
            raise RuntimeError(
                f"Decrypted backup verification failed: {verification['reason']}"
            )
        if output_dir.exists():
            if output_dir.is_dir():
                shutil.rmtree(output_dir)
            else:
                output_dir.unlink()
        os.replace(staging, output_dir)
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

    return {
        "status": "ok",
        "backup_path": str(encrypted_path),
        "target_dir": str(output_dir),
        "message": "Encrypted backup decrypted and verified",
    }


def run_restore_drill(
    backup_source: Path,
    *,
    key_file: Path | None = None,
    work_dir: Path | None = None,
) -> dict:
    """Restore a (optionally encrypted) backup and verify DB, Git, and evidence."""
    backup_source = Path(backup_source).resolve()
    encrypted = backup_source.is_file()
    if not backup_source.exists():
        raise FileNotFoundError(f"Backup source not found: {backup_source}")
    if encrypted and key_file is None:
        raise RuntimeError("Encryption key file is required for encrypted backups.")
    work_parent = Path(work_dir).resolve() if work_dir else None
    if work_parent:
        work_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="metis-restore-drill-", dir=work_parent
    ) as temp_root:
        temp_root_path = Path(temp_root)
        if encrypted:
            backup_dir = temp_root_path / "decrypted"
            decrypt_backup(backup_source, Path(key_file), backup_dir)
        else:
            verification = verify_backup(backup_source)
            if not verification["valid"]:
                raise RuntimeError(
                    f"Backup integrity verification failed: {verification['reason']}"
                )
            backup_dir = backup_source

        target = temp_root_path / "restored"
        restore_backup(backup_dir, target_dir=target, force=True)
        manifest = json.loads(
            (target / MANIFEST_FILENAME).read_text(encoding="utf-8")
        )

        db_path = target / DB_FILENAME
        if not _sqlite_integrity_ok(db_path):
            raise RuntimeError("Restored SQLite integrity check failed.")
        if not _sqlite_foreign_key_check_ok(db_path):
            raise RuntimeError("Restored SQLite foreign key check failed.")

        git_dir = target / "git"
        fsck = subprocess.run(
            [
                "git",
                "-C",
                str(git_dir),
                "fsck",
                "--full",
                "--strict",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if fsck.returncode != 0:
            raise RuntimeError("Restored Git repository failed fsck.")
        restored_head = _git_head(git_dir)
        expected_head = manifest.get("git_head")
        if expected_head and restored_head != expected_head:
            raise RuntimeError("Restored Git HEAD does not match the backup manifest.")

        evidence_dir = target / "evidence"
        artifacts: list[tuple[str, str, int]] = []
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
            try:
                rows = conn.execute(
                    "SELECT storage_ref, sha256, size_bytes "
                    "FROM evidence_evidenceartifact"
                ).fetchall()
                artifacts = [(str(r[0]), str(r[1]), int(r[2])) for r in rows]
            except sqlite3.Error as exc:
                raise RuntimeError(
                    "Restored database evidence metadata is unreadable."
                ) from exc
        evidence_root = evidence_dir.resolve()
        invalid = 0
        for storage_ref, expected_sha, expected_size in artifacts:
            rel = PurePosixPath(storage_ref)
            if not storage_ref or rel.is_absolute() or ".." in rel.parts:
                invalid += 1
                continue
            path = (evidence_dir / Path(*rel.parts)).resolve()
            try:
                path.relative_to(evidence_root)
            except ValueError:
                invalid += 1
                continue
            if not path.is_file():
                invalid += 1
                continue
            if path.stat().st_size != expected_size:
                invalid += 1
                continue
            if _sha256_file(path) != expected_sha:
                invalid += 1
                continue
        if invalid:
            raise RuntimeError(
                f"Evidence verification failed for {invalid} restored artifact(s)."
            )

    return {
        "status": "ok",
        "source": str(backup_source),
        "encrypted": encrypted,
        "checks": {
            "manifest": True,
            "database": True,
            "git": True,
            "evidence": True,
        },
        "artifact_count": len(artifacts),
        "git_head": restored_head,
        "message": "Restore drill completed: manifest, database, Git, and evidence verified",
    }


def prune_backups(root: Path, keep: int) -> dict:
    """Retain the newest ``keep`` timestamped backup recovery points under root."""
    if keep < 1:
        raise ValueError("keep must be at least 1")
    root = Path(root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Backup root not found: {root}")
    entries: list[Path] = []
    for path in sorted(root.iterdir(), key=lambda item: item.name):
        if path.name.startswith(".") or not _TIMESTAMPED_ENTRY_RE.match(path.name):
            continue
        if path.is_dir() and (path / MANIFEST_FILENAME).is_file():
            entries.append(path)
        elif path.is_file() and path.name.endswith(ENCRYPTED_ARCHIVE_SUFFIX):
            entries.append(path)
    removed: list[str] = []
    kept = entries[-keep:]
    for path in entries[:-keep]:
        removed.append(path.name)
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
            sidecar = path.with_name(path.name + CHECKSUM_SUFFIX)
            sidecar.unlink(missing_ok=True)
    return {
        "status": "ok",
        "root": str(root),
        "keep": keep,
        "kept": [path.name for path in kept],
        "removed": removed,
    }
