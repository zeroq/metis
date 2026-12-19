from datetime import datetime, timezone
import logging
import signal
import time
from pathlib import Path
from django.conf import settings
from django.db import connection

logger = logging.getLogger("metis.runtime")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

_SHUTDOWN_REQUESTED = False


def _handle_signal(signum, frame):
    global _SHUTDOWN_REQUESTED
    logger.info("Shutdown signal (%s) received. Finishing current cycle...", signum)
    _SHUTDOWN_REQUESTED = True


def _write_heartbeat(heartbeat_path: Path) -> None:
    heartbeat_path.parent.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc).isoformat()
    heartbeat_path.write_text(f"{now_utc}\n", encoding="utf-8")


def _remove_heartbeat(heartbeat_path: Path) -> None:
    if heartbeat_path.exists():
        heartbeat_path.unlink()


def check_worker_health(max_age_seconds: float | None = None) -> tuple[bool, str]:
    # 1. Verify SQLite connectivity
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1;")
    except Exception as exc:
        return False, f"Database check failed: {exc}"

    # 2. Verify heartbeat freshness
    heartbeat_path = settings.METIS_WORKER_HEARTBEAT_FILE
    if not heartbeat_path.exists():
        return False, f"Heartbeat file missing at {heartbeat_path}"

    try:
        raw_ts = heartbeat_path.read_text(encoding="utf-8").strip()
        last_beat = datetime.fromisoformat(raw_ts)
        age = (datetime.now(timezone.utc) - last_beat).total_seconds()
    except Exception as exc:
        return False, f"Invalid heartbeat content: {exc}"

    threshold = max_age_seconds or (settings.METIS_WORKER_POLL_INTERVAL * 3 + 2.0)
    if age > threshold:
        return False, f"Heartbeat stale ({age:.1f}s > {threshold:.1f}s)"

    return True, f"Healthy (last heartbeat {age:.1f}s ago)"


def run_worker() -> None:
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    poll_interval = settings.METIS_WORKER_POLL_INTERVAL
    max_concurrency = settings.METIS_WORKER_MAX_CONCURRENCY
    heartbeat_path = settings.METIS_WORKER_HEARTBEAT_FILE

    # Verify DB before starting loop
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1;")

    logger.info(
        "METIS runtime worker started (poll_interval=%ss, max_concurrency=%s).",
        poll_interval,
        max_concurrency,
    )

    try:
        while not _SHUTDOWN_REQUESTED:
            _write_heartbeat(heartbeat_path)
            # Phase 3 will claim persisted tasks here.
            time.sleep(poll_interval)
    finally:
        _remove_heartbeat(heartbeat_path)
        logger.info("METIS runtime worker stopped cleanly.")

