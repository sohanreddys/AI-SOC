"""Background threads driving the engine outside the request/response
cycle: one tails the real detections stream and starts matching
playbook runs, the other periodically expires stale approvals.

Design decision — plain daemon threads, not asyncio tasks:
`PlaybookEngine`/`SOARStore` are fully synchronous (`sqlite3`,
`subprocess`, `httpx.Client`), and `SOARStore`'s connection is opened
with `check_same_thread=False` specifically so it's safe to share
between these threads and FastAPI's own (uvicorn's threadpool-backed,
for sync route handlers) request handlers -- forcing this synchronous
work through `asyncio.to_thread` at every call site would add
indirection without changing what actually executes.
"""

from __future__ import annotations

import logging
import threading
import time
from enum import Enum
from typing import Any

from .auth import SYSTEM_TRIGGER_WORKER_PRINCIPAL
from .config import detections_path, kafka_bootstrap_servers, kafka_consumer_group, kafka_dlq_topic, kafka_enabled, kafka_topic
from .detection_source import DetectionSource, FileDetectionSource, KafkaDetectionSource
from .engine import PlaybookEngine

logger = logging.getLogger("soar_engine.worker")


def build_detection_source() -> DetectionSource:
    """File 13: selects exactly one active ingestion source, by config
    -- never both at once (dual-consumption would raise its own
    ordering/dedup questions this file deliberately doesn't take on).
    Kafka is opt-in (config.kafka_enabled(), default False); the file-
    tail path remains the default so existing local-dev/test behavior
    is unchanged unless an operator explicitly turns Kafka on."""
    if kafka_enabled():
        return KafkaDetectionSource(
            bootstrap_servers=kafka_bootstrap_servers(), topic=kafka_topic(),
            group_id=kafka_consumer_group(), dlq_topic=kafka_dlq_topic(),
        )
    return FileDetectionSource(detections_path())


class WorkerState(str, Enum):
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"


def _safe_error(exc: Exception) -> str:
    """A safe, generic description for /health -- never the exception's
    own str(), which can legitimately contain request/response bodies,
    URLs with embedded credentials, or other action-specific detail
    (see redaction.py's own docstring for why raw exception text is
    treated as untrusted here, same boundary)."""
    return f"{type(exc).__name__} in worker loop"


class WorkerHealth:
    """Thread-safe liveness state for TriggerWorker's two background
    loops, written only from inside those loops themselves (never a
    separate watchdog thread) -- that's what makes this able to catch a
    loop that is technically alive (thread.is_alive() == True) but
    permanently stalled (blocked I/O, a wedged synchronous call): a
    stalled loop simply stops calling in, and heartbeat_at goes stale.

    The tail loop is this worker's actual purpose (see module
    docstring) and drives the primary heartbeat/staleness signal at its
    own fast (sub-second) poll cadence. The expiry loop runs far more
    coarsely (default: every 30s) and reports its own heartbeat only
    for the combined `state` computation (either loop dying marks the
    whole worker failed) -- folding its 30s cadence into the tail
    loop's staleness threshold would make it look permanently "stale"
    between its own ticks.
    """

    def __init__(self, *, source: str = "file") -> None:
        # File 13: which DetectionSource is active ("file" or "kafka"),
        # set once at construction and surfaced read-only in snapshot()
        # -- purely descriptive. The heartbeat/staleness mechanism below
        # already generically covers "is the active ingestion loop alive
        # and ticking" for EITHER transport unchanged, since both
        # FileDetectionSource and KafkaDetectionSource call the same
        # on_poll callback (heartbeat_tail) once per poll iteration --
        # Kafka unavailability or a stalled consumer surfaces exactly the
        # same way a stalled file tail always has (heartbeat staleness or
        # mark_failed), not through a new set of states.
        self._source = source
        self._lock = threading.Lock()
        self._state = WorkerState.STARTING
        self._started_at = time.time()
        self._tail_heartbeat_at: float | None = None
        self._tail_success_at: float | None = None
        self._tail_running = False
        self._tail_stopped = False
        self._expiry_heartbeat_at: float | None = None
        self._expiry_running = False
        self._expiry_stopped = False
        self._last_error: str | None = None

    def heartbeat_tail(self) -> None:
        with self._lock:
            self._tail_heartbeat_at = time.time()
            self._tail_running = True
            self._recompute_state_locked()

    def mark_tail_success(self) -> None:
        with self._lock:
            self._tail_success_at = time.time()

    def heartbeat_expiry(self) -> None:
        with self._lock:
            self._expiry_heartbeat_at = time.time()
            self._expiry_running = True
            self._recompute_state_locked()

    def mark_stopping(self) -> None:
        with self._lock:
            if self._state != WorkerState.FAILED:
                self._state = WorkerState.STOPPING

    def mark_tail_stopped(self) -> None:
        with self._lock:
            self._tail_stopped = True
            self._recompute_state_locked()

    def mark_expiry_stopped(self) -> None:
        with self._lock:
            self._expiry_stopped = True
            self._recompute_state_locked()

    def mark_failed(self, loop: str, exc: Exception) -> None:
        with self._lock:
            self._state = WorkerState.FAILED
            self._last_error = f"{loop} loop: {_safe_error(exc)}"

    def _recompute_state_locked(self) -> None:
        if self._state == WorkerState.FAILED:
            return
        if self._tail_stopped and self._expiry_stopped:
            self._state = WorkerState.STOPPED
            return
        if self._state == WorkerState.STOPPING:
            return
        if self._tail_running and self._expiry_running:
            self._state = WorkerState.RUNNING

    def snapshot(self, *, heartbeat_timeout_seconds: float) -> dict[str, Any]:
        """A point-in-time read -- never mutates state, so repeated
        /health polling has no side effects on the worker itself."""
        with self._lock:
            state = self._state
            heartbeat_at = self._tail_heartbeat_at
            success_at = self._tail_success_at
            started_at = self._started_at
            error = self._last_error
        stale = state == WorkerState.RUNNING and (heartbeat_at is None or time.time() - heartbeat_at > heartbeat_timeout_seconds)
        return {
            "state": state.value,
            "source": self._source,
            "started_at": started_at,
            "heartbeat_at": heartbeat_at,
            "last_success_at": success_at,
            "stale": stale,
            "error": error,
        }


class TriggerWorker:
    def __init__(
        self, engine: PlaybookEngine, *, simulate_default: bool = True, expiry_interval_seconds: float = 30.0,
        source: DetectionSource | None = None,
    ) -> None:
        self._engine = engine
        self._simulate_default = simulate_default
        self._expiry_interval_seconds = expiry_interval_seconds
        self._stop = threading.Event()
        self._tail_thread: threading.Thread | None = None
        self._expiry_thread: threading.Thread | None = None
        # File 13: defaults to config-selected file-or-Kafka source
        # (build_detection_source()); tests inject their own (a fake file
        # dir, or a KafkaDetectionSource wired to a fake consumer) so
        # nothing here depends on a real broker.
        self._source = source if source is not None else build_detection_source()
        self._source_kind = "kafka" if isinstance(self._source, KafkaDetectionSource) else "file"
        self.health = WorkerHealth(source=self._source_kind)

    def start(self) -> None:
        self._tail_thread = threading.Thread(target=self._tail_loop, daemon=True, name="soar-trigger-tail")
        self._expiry_thread = threading.Thread(target=self._expiry_loop, daemon=True, name="soar-approval-expiry")
        self._tail_thread.start()
        self._expiry_thread.start()

    def stop(self, *, join_timeout_seconds: float = 5.0) -> None:
        # Joins both threads before returning -- the caller (service.py's
        # lifespan) closes SOARStore right after stop(), and that
        # connection is shared with these threads (check_same_thread=
        # False). Without waiting here, a thread could still be mid-
        # query (engine.expire_stale_approvals()/start_run()) when the
        # connection closes underneath it, which is a real SQLite-level
        # crash, not just a Python exception -- confirmed by reproducing
        # it via this file's own tests before this fix (short
        # expiry_interval_seconds start/stop cycles made the race easy
        # to hit). Both loops check self._stop promptly (the tail loop's
        # on_poll fires every ~poll_interval; Event.wait() returns
        # immediately on set(), not after its timeout), so this is a
        # fast join under normal operation, not a real shutdown delay.
        self.health.mark_stopping()
        self._stop.set()
        for thread in (self._tail_thread, self._expiry_thread):
            if thread is not None:
                thread.join(timeout=join_timeout_seconds)
                if thread.is_alive():
                    logger.warning("%s did not stop within %.1fs of stop() being called", thread.name, join_timeout_seconds)

    def _on_malformed(self, _raw: str, error: Exception) -> None:
        # `_raw` deliberately unused beyond this point -- an undecodable
        # payload is exactly the thing that can't be trusted to be safe
        # to log/audit verbatim (see engine.py's record_ingestion_
        # rejection docstring). Only the exception's type name is safe,
        # generic, non-secret-bearing description recorded.
        try:
            self._engine.record_ingestion_rejection(source=self._source_kind, reason=type(error).__name__, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
        except Exception:
            logger.exception("failed to record ingestion-rejection audit event -- continuing")

    def _tail_loop(self) -> None:
        # File 13: source-agnostic -- self._source is either a
        # FileDetectionSource (default) or a KafkaDetectionSource
        # (AISOC_KAFKA_ENABLED=true), both yielding the same DetectionEvent
        # envelope via the same events()/on_poll contract FileTailer
        # originally established, so this loop's own logic (heartbeat,
        # per-event exception isolation, health on fatal failure) is
        # completely unchanged from before this file.
        try:
            for event, ack in self._source.events(self._stop, on_poll=self.health.heartbeat_tail, on_malformed=self._on_malformed):
                try:
                    for playbook in self._engine.find_matching_playbooks(event.detection):
                        self._engine.start_run(playbook, detection=event.detection, simulate=self._simulate_default, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
                    self.health.mark_tail_success()
                    # Only ack (for Kafka: only commit the offset) once
                    # processing genuinely completed without raising --
                    # File 13 Step 6's "acknowledge only after durable
                    # processing" / "a processing failure does not
                    # incorrectly acknowledge the event". A caught
                    # exception below means ack() is never called, so a
                    # Kafka-sourced event is safely redelivered; the
                    # DB-level dedup (store.py's idx_runs_dedup) is what
                    # makes that redelivery safe rather than a duplicate
                    # run for any playbook that already succeeded.
                    ack()
                except Exception:
                    logger.exception("failed to process detection event %s", event.event_id)
        except Exception as exc:
            logger.exception("trigger-tail loop crashed unexpectedly")
            self.health.mark_failed("tail", exc)
            return
        self.health.mark_tail_stopped()

    def _expiry_loop(self) -> None:
        try:
            while not self._stop.is_set():
                self.health.heartbeat_expiry()
                try:
                    self._engine.expire_stale_approvals()
                except Exception:
                    logger.exception("approval expiry sweep failed")
                self._stop.wait(self._expiry_interval_seconds)
        except Exception as exc:
            logger.exception("approval-expiry loop crashed unexpectedly")
            self.health.mark_failed("expiry", exc)
            return
        self.health.mark_expiry_stopped()
