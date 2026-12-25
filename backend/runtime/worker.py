import logging
import os
import signal
import socket
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor, wait
from datetime import UTC, datetime
from pathlib import Path

from apps.agents import services as agent_services
from apps.agents.autonomy import process_engagement_workflow
from django.conf import settings
from django.db import close_old_connections, connection

from runtime.orchestration.runner import execute_agent_run
from runtime.providers.registry import get_provider

logger = logging.getLogger("metis.runtime")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

_SHUTDOWN_REQUESTED = False
_SIGNAL_EVENT: threading.Event | None = None


def _handle_signal(signum, frame):
    global _SHUTDOWN_REQUESTED
    logger.info("Shutdown signal (%s) received. Finishing current cycle...", signum)
    _SHUTDOWN_REQUESTED = True
    if _SIGNAL_EVENT is not None:
        _SIGNAL_EVENT.set()


def _write_heartbeat(heartbeat_path: Path) -> None:
    heartbeat_path.parent.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(UTC).isoformat()
    heartbeat_path.write_text(f"{now_utc}\n", encoding="utf-8")


def _remove_heartbeat(heartbeat_path: Path) -> None:
    if heartbeat_path.exists():
        heartbeat_path.unlink()


def check_worker_health(max_age_seconds: float | None = None) -> tuple[bool, str]:
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1;")
    except Exception as exc:  # noqa: BLE001 - health check reports failure text
        return False, f"Database check failed: {exc}"

    heartbeat_path = settings.METIS_WORKER_HEARTBEAT_FILE
    if not heartbeat_path.exists():
        return False, f"Heartbeat file missing at {heartbeat_path}"

    try:
        raw_ts = heartbeat_path.read_text(encoding="utf-8").strip()
        last_beat = datetime.fromisoformat(raw_ts)
        age = (datetime.now(UTC) - last_beat).total_seconds()
    except Exception as exc:  # noqa: BLE001 - health check reports failure text
        return False, f"Invalid heartbeat content: {exc}"

    threshold = max_age_seconds or (settings.METIS_WORKER_POLL_INTERVAL * 3 + 2.0)
    if age > threshold:
        return False, f"Heartbeat stale ({age:.1f}s > {threshold:.1f}s)"

    return True, f"Healthy (last heartbeat {age:.1f}s ago)"


def _default_worker_id() -> str:
    if settings.METIS_WORKER_ID:
        return settings.METIS_WORKER_ID
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


class Worker:
    """Bounded concurrent runtime worker consuming persisted queued tasks."""

    def __init__(
        self,
        *,
        worker_id: str | None = None,
        poll_interval: float | None = None,
        max_concurrency: int | None = None,
        engagement_max_concurrency: int | None = None,
        agent_max_concurrency: int | None = None,
        lease_seconds: float | None = None,
        shutdown_grace_seconds: float | None = None,
        provider_factory=None,
        catalog=None,
        heartbeat_path: Path | None = None,
    ) -> None:
        self.worker_id = worker_id or _default_worker_id()
        self.poll_interval = float(
            settings.METIS_WORKER_POLL_INTERVAL if poll_interval is None else poll_interval
        )
        self.max_concurrency = max(
            1,
            int(
                settings.METIS_WORKER_MAX_CONCURRENCY
                if max_concurrency is None
                else max_concurrency
            ),
        )
        self.engagement_max_concurrency = max(
            1,
            int(
                settings.METIS_WORKER_ENGAGEMENT_MAX_CONCURRENCY
                if engagement_max_concurrency is None
                else engagement_max_concurrency
            ),
        )
        self.agent_max_concurrency = max(
            1,
            int(
                settings.METIS_WORKER_AGENT_MAX_CONCURRENCY
                if agent_max_concurrency is None
                else agent_max_concurrency
            ),
        )
        self.lease_seconds = float(
            settings.METIS_WORKER_LEASE_SECONDS if lease_seconds is None else lease_seconds
        )
        self.shutdown_grace_seconds = float(
            settings.METIS_WORKER_SHUTDOWN_GRACE_SECONDS
            if shutdown_grace_seconds is None
            else shutdown_grace_seconds
        )
        self.provider_factory = provider_factory or get_provider
        self.catalog = catalog
        self.heartbeat_path = heartbeat_path or settings.METIS_WORKER_HEARTBEAT_FILE
        self._executor: ThreadPoolExecutor | None = None
        self._active: dict[Future, str] = {}
        self._shutdown_event = threading.Event()
        self._lock = threading.Lock()

    # ------------------------------------------------------------ lifecycle

    def request_shutdown(self) -> None:
        self._shutdown_event.set()

    def _ensure_executor(self) -> ThreadPoolExecutor:
        if self._executor is None:
            self._executor = ThreadPoolExecutor(
                max_workers=self.max_concurrency,
                thread_name_prefix="metis-worker",
            )
        return self._executor

    def _execute(self, run_id) -> None:
        close_old_connections()
        try:
            run = execute_agent_run(
                run_id=run_id,
                provider_factory=self.provider_factory,
                catalog=self.catalog,
                shutdown_event=self._shutdown_event,
            )
            if run is not None and run.engagement_id:
                engagement = run.engagement
                engagement.refresh_from_db(fields=["status", "slug"])
                process_engagement_workflow(engagement=engagement)
        except Exception as exc:
            logger.exception("Unhandled error while executing agent run %s", run_id)
            try:
                from apps.agents.models import AgentRun

                run = AgentRun.objects.filter(pk=run_id).first()
                if run is not None and run.status in agent_services.ACTIVE_RUN_STATUSES:
                    agent_services.fail_run(
                        run_id=run.id,
                        error_message=(
                            "Unhandled runtime error: "
                            f"{type(exc).__name__}: {exc}"
                        ),
                    )
            except Exception:
                logger.exception(
                    "Failed to capture failure reason for agent run %s", run_id
                )
        finally:
            close_old_connections()

    # -------------------------------------------------------------- cycles

    def _collect_finished(self) -> None:
        with self._lock:
            done = [future for future in self._active if future.done()]
            for future in done:
                run_id = self._active.pop(future)
                try:
                    future.result()
                except Exception:
                    logger.exception("Agent run future failed for %s", run_id)

    def _active_run_ids(self) -> list:
        with self._lock:
            return list(self._active.values())

    def run_once(self) -> int:
        """Recover expired leases then claim as many tasks as capacity allows.

        Submitted runs execute asynchronously; call ``wait_for_idle()`` to wait
        for them in tests or single-shot tooling.
        """
        self._collect_finished()
        try:
            from apps.approvals.services import expire_stale_approvals

            expired = expire_stale_approvals()
            if expired:
                logger.warning("Expired %s stale approval request(s).", len(expired))
        except Exception:
            logger.exception("Failed to expire stale approval requests.")
        try:
            recovered = agent_services.recover_stale_runs()
            if recovered:
                logger.warning("Recovered %s stale agent run(s).", len(recovered))
        except Exception:
            logger.exception("Failed to recover stale agent runs.")

        active_run_ids = self._active_run_ids()
        if active_run_ids:
            try:
                agent_services.renew_leases(
                    worker_id=self.worker_id,
                    run_ids=active_run_ids,
                    lease_seconds=self.lease_seconds,
                )
            except Exception:
                logger.exception("Failed to renew leases.")

        claimed_count = 0
        executor = self._ensure_executor()
        while len(self._active_run_ids()) < self.max_concurrency:
            try:
                claimed = agent_services.claim_next_task(
                    worker_id=self.worker_id,
                    lease_seconds=self.lease_seconds,
                    max_per_engagement=self.engagement_max_concurrency,
                    max_per_agent=self.agent_max_concurrency,
                    max_for_worker=self.max_concurrency,
                )
                if claimed is None:
                    claimed = agent_services.claim_next_resumable_run(
                        worker_id=self.worker_id,
                        lease_seconds=self.lease_seconds,
                        max_per_engagement=self.engagement_max_concurrency,
                        max_per_agent=self.agent_max_concurrency,
                        max_for_worker=self.max_concurrency,
                    )
            except Exception:
                logger.exception("Failed to claim next task.")
                break
            if claimed is None:
                break
            _, run = claimed
            future = executor.submit(self._execute, run.id)
            with self._lock:
                self._active[future] = str(run.id)
            claimed_count += 1
        return claimed_count

    def wait_for_idle(self, timeout: float | None = None) -> bool:
        """Wait for all currently submitted runs to finish; True if drained."""
        with self._lock:
            futures = list(self._active)
        if not futures:
            return True
        done, _ = wait(futures, timeout=timeout)
        self._collect_finished()
        return len(done) == len(futures)

    def run_forever(self, shutdown_event: threading.Event | None = None) -> None:
        global _SIGNAL_EVENT
        stop_event = shutdown_event or self._shutdown_event
        if shutdown_event is not None:
            # Link external stop event into execution cancellation checks.
            self._shutdown_event = shutdown_event
        _SIGNAL_EVENT = stop_event

        with connection.cursor() as cursor:
            cursor.execute("SELECT 1;")
        logger.info(
            "METIS runtime worker %s started (poll_interval=%ss, max_concurrency=%s, "
            "engagement_max_concurrency=%s, agent_max_concurrency=%s, "
            "lease_seconds=%ss).",
            self.worker_id,
            self.poll_interval,
            self.max_concurrency,
            self.engagement_max_concurrency,
            self.agent_max_concurrency,
            self.lease_seconds,
        )

        try:
            while not stop_event.is_set() and not _SHUTDOWN_REQUESTED:
                _write_heartbeat(self.heartbeat_path)
                self.run_once()
                stop_event.wait(self.poll_interval)
        finally:
            self._shutdown_event.set()
            self._collect_finished()
            try:
                drained = self.wait_for_idle(timeout=self.shutdown_grace_seconds)
            except Exception:  # noqa: BLE001
                drained = False
            if not drained:
                for run_id in self._active_run_ids():
                    try:
                        agent_services.interrupt_run(
                            run_id=run_id,
                            reason="Worker shutdown grace period expired.",
                        )
                    except Exception:
                        logger.exception("Failed to interrupt run %s during shutdown", run_id)
            if self._executor is not None:
                self._executor.shutdown(wait=True, cancel_futures=True)
                self._executor = None
            self._active.clear()
            _remove_heartbeat(self.heartbeat_path)
            connection.close()
            logger.info("METIS runtime worker stopped cleanly.")


def run_worker() -> None:
    global _SHUTDOWN_REQUESTED
    _SHUTDOWN_REQUESTED = False
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    Worker().run_forever()
