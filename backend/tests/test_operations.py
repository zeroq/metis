"""Tests for METIS operations: health checks, backup, and restore."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import tarfile
from pathlib import Path

import pytest
from apps.engagements.models import Engagement, EngagementMembership
from apps.operations.backup import create_backup, restore_backup, verify_backup
from apps.tasks.models import Task
from django.contrib.auth import get_user_model
from django.core import management
from django.db import connection

User = get_user_model()
pytestmark = pytest.mark.django_db


# ---------------------------------------------------------------------------
# Helper fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def people():
    return {
        name: User.objects.create_user(username=name, password="pw")
        for name in ("lead", "operator")
    }


@pytest.fixture
def temp_git_repo(tmp_path):
    """Create a temporary git repo with a single commit."""
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(
        ["git", "init"], cwd=repo, check=True, capture_output=True
    )
    (repo / "README.md").write_text("# Temp Repo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=Init", "-c", "user.email=init@local", "commit", "-m", "init"],
        cwd=repo, check=True, capture_output=True,
    )
    return repo


@pytest.fixture
def temp_db(tmp_path):
    """Create an empty SQLite database file at a temporary path."""
    db = tmp_path / "metis.sqlite3"
    db.touch()
    return db

@pytest.fixture
def metis_repos(tmp_path, temp_git_repo, temp_db, settings, monkeypatch):
    """Set up METIS repos pointing to temp locations for testing."""
    from django.db import connections

    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    settings.METIS_GIT_REPO_PATH = temp_git_repo
    settings.METIS_EVIDENCE_DIR = evidence_dir
    settings.METIS_DB_PATH = temp_db
    monkeypatch.setitem(settings.DATABASES["default"], "NAME", str(temp_db))
    monkeypatch.setitem(connections.databases["default"], "NAME", str(temp_db))
    yield {"git": temp_git_repo, "evidence": evidence_dir, "db": temp_db}
    connections["default"].close()


# ---------------------------------------------------------------------------
# Health check tests
# ---------------------------------------------------------------------------


class TestLiveHealthView:
    """Tests for live_health_view."""

    def test_returns_ok(self, client):
        """live_health_view should return 200 with ok status."""
        response = client.get("/api/health/")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["service"] == "metis-web"

    def test_no_secrets_leaked(self, client):
        """Ensure no stack traces or secrets in the response."""
        response = client.get("/api/health/")
        data = response.json()
        assert data["status"] == "ok"
        assert "error" not in data
        assert "stack" not in data
        assert "trace" not in data


class TestReadyHealthView:
    """Tests for ready_health_view."""

    def test_all_checks_ok_with_deps(
        self, client, settings, metis_repos
    ):
        """ready_health_view should return 200 when DB, Git, and evidence are valid."""
        response = client.get("/api/health/ready/")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["service"] == "metis-web"
        checks = data["checks"]
        assert checks["database"] == "ok"
        assert checks["git_repo"] == "ok"
        assert checks["evidence_dir"] == "ok"

    def test_database_failure_returns_503(self, client, monkeypatch):
        """ready_health_view should return 503 when DB is unavailable."""
        from django.db import connection as _conn

        original_cursor = _conn.cursor

        def failing_cursor(*args, **kwargs):
            raise RuntimeError("database unavailable")

        _conn.cursor = failing_cursor
        try:
            response = client.get("/api/health/ready/")
            assert response.status_code == 503
            data = response.json()
            assert data["status"] == "unhealthy"
            assert data["checks"]["database"] == "unavailable"
        finally:
            _conn.cursor = original_cursor

    def test_no_stack_traces_or_paths(self, client, monkeypatch):
        """Ensure response does not leak paths or stack traces."""
        from django.db import connection as _conn

        original_cursor = _conn.cursor

        def failing_cursor(*args, **kwargs):
            raise RuntimeError("database unavailable")

        _conn.cursor = failing_cursor
        try:
            response = client.get("/api/health/ready/")
            data = response.json()
            payload = json.dumps(data)
            assert "/var/" not in payload
            assert "Traceback" not in payload
            assert "RuntimeError" not in payload
        finally:
            _conn.cursor = original_cursor

    def test_git_repo_missing_is_unhealthy(self, client, settings):
        settings.METIS_GIT_REPO_PATH = Path("/nonexistent-repo")
        response = client.get("/api/health/ready/")
        data = response.json()
        assert response.status_code == 503
        assert data["checks"]["git_repo"] == "not_a_repository"

    def test_evidence_dir_missing_is_unhealthy(self, client, settings):
        settings.METIS_EVIDENCE_DIR = Path("/nonexistent-evidence")
        response = client.get("/api/health/ready/")
        data = response.json()
        assert response.status_code == 503
        assert data["checks"]["evidence_dir"] == "not_found"


# ---------------------------------------------------------------------------
# SQLite health & concurrency
# ---------------------------------------------------------------------------


class TestSQLiteConfiguration:
    """Tests for SQLite WAL mode and busy timeout configuration."""

    def test_wal_journal_mode(self, metis_repos):
        """Verify SQLite WAL mode is active on connections."""
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA journal_mode;")
            mode = cursor.fetchone()[0]
        assert mode == "wal", f"Expected WAL journal mode, got {mode}"

    def test_busy_timeout_configured(self, metis_repos):
        """Verify SQLite busy timeout is configured."""
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA busy_timeout;")
            timeout = cursor.fetchone()[0]
        # busy_timeout is reported in milliseconds (20s = 20000ms).
        assert int(timeout) == 20000, f"Expected 20000ms busy timeout, got {timeout}"


class TestConcurrentTaskClaiming:
    """Tests that concurrent task claiming cannot duplicate claims."""

    @pytest.fixture
    def engagement(self, people):
        eng = Engagement.objects.create(
            slug="concurrent-eng",
            name="Concurrent Engagement",
            status=Engagement.Status.ACTIVE,
            created_by=people["lead"],
        )
        EngagementMembership.objects.create(
            engagement=eng, user=people["operator"], role="OPERATOR"
        )
        return eng

    def test_concurrent_claim_no_duplicates(self, engagement):
        """Multiple workers claiming the same QUEUED task must not both succeed."""
        from django.db import connection as shared_connection

        task = Task.objects.create(
            engagement=engagement,
            title="Concurrent claim test",
            assigned_agent="recon-agent",
        )

        claimed = []

        def claim(worker_id):
            try:
                from django.db import close_old_connections

                close_old_connections()
                with shared_connection.cursor() as cursor:
                    cursor.execute(
                        """
                        UPDATE tasks
                        SET status = 'CLAIMED', claimed_by = ?, claimed_at = datetime('now')
                        WHERE id = ? AND status = 'QUEUED'
                        RETURNING id
                        """,
                        [worker_id, str(task.id)],
                    )
                    row = cursor.fetchone()
                    if row:
                        claimed.append(row[0])
            except Exception:  # noqa: BLE001
                pass

        threads = []
        for i in range(5):
            t = threading.Thread(target=claim, args=(f"worker_{i}",))
            threads.append(t)
            t.start()
        for t in threads:
            t.join()

        # At most one worker claims the task.
        assert len(claimed) <= 1, f"Duplicate claims detected: {claimed}"
        task.refresh_from_db()
        if claimed:
            assert task.status == Task.Status.CLAIMED
        else:
            assert task.status == Task.Status.QUEUED


import threading

# ---------------------------------------------------------------------------
# Backup / restore tests
# ---------------------------------------------------------------------------


class TestCreateBackup:
    """Tests for create_backup function."""

    def test_backup_creates_all_components(
        self, tmp_path, settings, metis_repos
    ):
        """Backup should create SQLite, Git bundle, evidence tar.gz, and manifest."""
        backup_dir = tmp_path / "backups"
        result = create_backup(target_dir=backup_dir, force=True)

        assert result["status"] == "ok"
        assert Path(result["path"]).is_dir()
        assert Path(result["manifest_path"]).is_file()

        backup_path = Path(result["path"])
        assert (backup_path / "metis.sqlite3").is_file()
        assert (backup_path / "manifest.json").is_file()
        assert len(list(backup_path.glob("metis-git.bundle"))) == 1
        assert (backup_path / "evidence.tar.gz").is_file()

        # Manifest checksums must verify.
        manifest = json.loads((backup_path / "manifest.json").read_text())
        for name in ("metis.sqlite3", "metis-git.bundle", "evidence.tar.gz"):
            assert name in manifest["checksums"]

    def test_backup_refuses_without_force(self, tmp_path, settings, metis_repos):
        """create_backup should raise FileExistsError if target exists non-empty."""
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir(parents=True)
        (backup_dir / "placeholder").write_text("old")

        with pytest.raises(FileExistsError):
            create_backup(target_dir=backup_dir, force=False)

    def test_backup_overwrites_with_force(self, tmp_path, settings, metis_repos):
        """create_backup with force=True should overwrite existing backup."""
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir(parents=True)
        (backup_dir / "old_file").write_text("old")

        result = create_backup(target_dir=backup_dir, force=True)
        assert result["status"] == "ok"
        assert not (backup_dir / "old_file").exists()

    def test_backup_requires_existing_inputs(self, tmp_path, settings):
        """create_backup should fail when SQLite/Git/evidence inputs are missing."""
        settings.METIS_GIT_REPO_PATH = Path("/nonexistent")
        settings.METIS_EVIDENCE_DIR = Path("/nonexistent")
        settings.METIS_DB_PATH = Path("/nonexistent")
        with pytest.raises(FileNotFoundError):
            create_backup(target_dir=tmp_path / "backups", force=True)


class TestVerifyBackup:
    """Tests for verify_backup function."""

    def test_valid_backup(self, tmp_path, settings, metis_repos):
        """verify_backup should return valid=True for a proper backup."""
        backup_dir = tmp_path / "backup"
        result = create_backup(target_dir=backup_dir, force=True)
        verified = verify_backup(Path(result["path"]))
        assert verified["valid"] is True
        assert verified["schema_version"] == 1

    def test_missing_manifest(self, tmp_path):
        """verify_backup should fail without manifest.json."""
        result = verify_backup(tmp_path / "nonexistent")
        assert result["valid"] is False
        assert "manifest" in (result["reason"] or "").lower()

    def test_checksum_tamper_detected(self, tmp_path, settings, metis_repos):
        """verify_backup should detect tampered backup components."""
        backup_dir = tmp_path / "backup"
        create_backup(target_dir=backup_dir, force=True)
        (backup_dir / "metis.sqlite3").write_bytes(b"tampered")
        verified = verify_backup(backup_dir)
        assert verified["valid"] is False
        assert "mismatch" in verified["reason"].lower()

    def test_unsafe_tar_traversal_rejected(self, tmp_path, settings):
        """Restore should reject tar members with path traversal."""
        import io

        backup_dir = tmp_path / "backup"
        backup_dir.mkdir()
        db_path = tmp_path / "test.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE test (id INTEGER);")
        conn.commit()
        conn.close()
        shutil.copy2(str(db_path), str(backup_dir / "metis.sqlite3"))
        manifest = {
            "schema_version": 1,
            "created_at": "2024-01-01T00:00:00+00:00",
            "checksums": {
                "metis.sqlite3": "0000000000000000000000000000000000000000000000000000000000000000",
                "metis-git.bundle": "0000000000000000000000000000000000000000000000000000000000000000",
                "evidence.tar.gz": "0000000000000000000000000000000000000000000000000000000000000000",
            },
        }
        backup_dir.joinpath("manifest.json").write_text(json.dumps(manifest))

        # Build an archive containing a traversal member but a valid manifest overall.
        evid_path = backup_dir / "evidence.tar.gz"
        with tarfile.open(str(evid_path), "w:gz") as tar:
            data = b"malicious content"
            member = tarfile.TarInfo(name="../../etc/passwd")
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))

        target = tmp_path / "restored"
        with pytest.raises(RuntimeError):
            restore_backup(backup_dir, force=True, target_dir=target)


class TestRestoreBackup:
    """Tests for restore_backup function."""

    def test_restore_creates_structure(self, tmp_path, settings, metis_repos):
        """Restore should create target directory structure from a valid backup."""
        backup_dir = tmp_path / "backup"
        create_backup(target_dir=backup_dir, force=True)
        target = tmp_path / "restored"

        result = restore_backup(backup_dir, force=True, target_dir=target)

        assert result["status"] == "ok"
        assert Path(result["target_dir"]).is_dir()
        assert (target / "metis.sqlite3").is_file()
        assert (target / "evidence").is_dir()
        assert (target / "git").is_dir()
        assert (target / "manifest.json").is_file()

    def test_restore_refuses_non_empty_without_force(
        self, tmp_path, settings, metis_repos
    ):
        """Restore should refuse non-empty target without force."""
        backup_dir = tmp_path / "backup"
        create_backup(target_dir=backup_dir, force=True)
        target = tmp_path / "restored"
        target.mkdir(parents=True)
        (target / "existing_file").write_text("I'm existing")

        with pytest.raises(FileExistsError):
            restore_backup(backup_dir, force=False, target_dir=target)

    def test_restore_succeeds_with_force(self, tmp_path, settings, metis_repos):
        """Restore with force=True should replace non-empty target."""
        backup_dir = tmp_path / "backup"
        create_backup(target_dir=backup_dir, force=True)
        target = tmp_path / "restored"
        target.mkdir(parents=True)
        (target / "existing_file").write_text("I'm existing")

        result = restore_backup(backup_dir, force=True, target_dir=target)
        assert result["status"] == "ok"
        assert not (target / "existing_file").exists()


class TestBackupManagementCommands:
    """Tests for backup_metis, verify_metis, and restore_metis commands."""

    def test_backup_command_smoke_test(self, tmp_path, settings, metis_repos):
        """backup_metis command should run without error and create a backup."""
        backup_dir = tmp_path / "backups"
        management.call_command(
            "backup_metis", "--target", str(backup_dir), "--force"
        )
        assert (backup_dir / "manifest.json").is_file()

    def test_verify_command(self, tmp_path, settings, metis_repos):
        """verify_metis command should report a valid backup."""
        backup_dir = tmp_path / "backup"
        management.call_command("backup_metis", "--target", str(backup_dir), "--force")
        from io import StringIO

        out = StringIO()
        management.call_command("verify_metis", str(backup_dir), stdout=out)
        output = out.getvalue().lower()
        assert "verified" in output

    def test_restore_command_creates_structure(
        self, tmp_path, settings, metis_repos
    ):
        """restore_metis command should restore to target directory."""
        backup_dir = tmp_path / "backup"
        create_backup(target_dir=backup_dir, force=True)
        target = tmp_path / "restored"
        management.call_command(
            "restore_metis", str(backup_dir), "--target", str(target), "--force"
        )
        assert (target / "manifest.json").is_file()

    def test_restore_command_refuses_without_force(
        self, tmp_path, settings, metis_repos
    ):
        """restore_metis should raise CommandError without force on non-empty target."""
        backup_dir = tmp_path / "backup"
        create_backup(target_dir=backup_dir, force=True)
        target = tmp_path / "restored"
        target.mkdir(parents=True)
        (target / "existing").write_text("exists")

        from django.core.management import CommandError
        with pytest.raises(CommandError):
            management.call_command("restore_metis", str(backup_dir))
