"""Safe, secret-free liveness and readiness probes."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

from django.conf import settings
from django.db import connection
from django.http import JsonResponse


def live_health_view(request):
    """Liveness probe: the web process is running and serving HTTP."""
    return JsonResponse({"status": "ok", "service": "metis-web"}, status=200)


def _database_status() -> str:
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1;")
            cursor.fetchone()
        return "ok"
    except Exception:  # noqa: BLE001 - never expose exception details or paths
        return "unavailable"


def _git_status() -> str:
    configured = getattr(settings, "METIS_GIT_REPO_PATH", None)
    if not configured:
        return "not_configured"
    repo = Path(configured).resolve()
    if not repo.is_dir() or not (repo / ".git").exists():
        return "not_a_repository"
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip() == "true":
            return "ok"
    except Exception:  # noqa: BLE001 - safe failure status only
        pass
    return "not_a_repository"


def _evidence_status() -> str:
    configured = getattr(settings, "METIS_EVIDENCE_DIR", None)
    if not configured:
        return "not_configured"
    directory = Path(configured).resolve()
    if not directory.is_dir():
        return "not_found"
    if not os.access(directory, os.W_OK | os.X_OK):
        return "not_writable"
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".metis-ready-", delete=True):
            pass
    except OSError:
        return "not_writable"
    return "ok"


def ready_health_view(request):
    """Readiness probe checking database, Git repository, and evidence store."""
    checks = {
        "database": _database_status(),
        "git_repo": _git_status(),
        "evidence_dir": _evidence_status(),
    }
    healthy = all(value == "ok" for value in checks.values())
    return JsonResponse(
        {
            "status": "ok" if healthy else "unhealthy",
            "service": "metis-web",
            "checks": checks,
        },
        status=200 if healthy else 503,
    )
