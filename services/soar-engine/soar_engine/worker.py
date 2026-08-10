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

import json
import logging
import threading

from .auth import SYSTEM_TRIGGER_WORKER_PRINCIPAL
from .config import detections_path
from .engine import PlaybookEngine
from .file_tail import FileTailer

logger = logging.getLogger("soar_engine.worker")


class TriggerWorker:
    def __init__(self, engine: PlaybookEngine, *, simulate_default: bool = True, expiry_interval_seconds: float = 30.0) -> None:
        self._engine = engine
        self._simulate_default = simulate_default
        self._expiry_interval_seconds = expiry_interval_seconds
        self._stop = threading.Event()
        self._tail_thread: threading.Thread | None = None
        self._expiry_thread: threading.Thread | None = None

    def start(self) -> None:
        self._tail_thread = threading.Thread(target=self._tail_loop, daemon=True, name="soar-trigger-tail")
        self._expiry_thread = threading.Thread(target=self._expiry_loop, daemon=True, name="soar-approval-expiry")
        self._tail_thread.start()
        self._expiry_thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _tail_loop(self) -> None:
        tailer = FileTailer(detections_path())
        for line in tailer.lines(self._stop.is_set):
            if not line.strip():
                continue
            try:
                detection = json.loads(line)
            except json.JSONDecodeError:
                logger.warning("skipping malformed detection line")
                continue
            try:
                for playbook in self._engine.find_matching_playbooks(detection):
                    self._engine.start_run(playbook, detection=detection, simulate=self._simulate_default, actor=SYSTEM_TRIGGER_WORKER_PRINCIPAL)
            except Exception:
                logger.exception("failed to process detection %s", detection.get("detection_id"))

    def _expiry_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._engine.expire_stale_approvals()
            except Exception:
                logger.exception("approval expiry sweep failed")
            self._stop.wait(self._expiry_interval_seconds)
