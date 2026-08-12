"""A minimal, dependency-free circuit breaker for outbound calls to
other services (explainable-ai, soar-engine) -- the piece that was
missing from `app/routers/explain.py`'s retry path: without it, every
request to a known-down backend pays the full client timeout, one
request at a time, which under real load can exhaust the sync ASGI
threadpool this ­process handles requests on.

Three states, the standard circuit-breaker state machine:

- CLOSED: normal operation. Calls go through; failures are counted.
- OPEN: the backend has failed `failure_threshold` times in a row.
  Calls are rejected immediately (raising `CircuitOpenError`, never
  attempting the network call) until `recovery_timeout` has elapsed.
- HALF_OPEN: one probe call is allowed through after the recovery
  timeout. Success closes the circuit again; failure re-opens it and
  resets the recovery clock.

Design decision -- a plain `threading.Lock`, not `asyncio`: FastAPI
routes in this codebase are synchronous `def` handlers (see
`routers/explain.py`), which Starlette runs in a worker thread pool,
not the event loop -- a breaker guarding a call made from those threads
needs real thread safety, not asyncio's single-threaded cooperative
safety.
"""

from __future__ import annotations

import threading
import time
from enum import Enum


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitOpenError(Exception):
    """Raised by `CircuitBreaker.before_call()` when the circuit is open
    -- callers must not attempt the guarded operation, and should treat
    this the same as any other "backend unavailable" failure."""

    def __init__(self, name: str, retry_after_seconds: float) -> None:
        self.name = name
        self.retry_after_seconds = retry_after_seconds
        super().__init__(f"circuit '{name}' is open -- retry after {retry_after_seconds:.1f}s")


class CircuitBreaker:
    def __init__(self, name: str, *, failure_threshold: int = 5, recovery_timeout: float = 30.0) -> None:
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self._lock = threading.Lock()
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        with self._lock:
            return self._current_state_locked()

    def _current_state_locked(self) -> CircuitState:
        """Computes the effective state, including the OPEN -> HALF_OPEN
        transition, which is time-based rather than event-based: nothing
        "pushes" the breaker into HALF_OPEN, the next caller to check
        after `recovery_timeout` has elapsed simply finds it there."""
        if self._state is CircuitState.OPEN and self._opened_at is not None:
            if time.monotonic() - self._opened_at >= self.recovery_timeout:
                return CircuitState.HALF_OPEN
        return self._state

    def before_call(self) -> None:
        """Call before attempting the guarded operation. Raises
        `CircuitOpenError` if the circuit is open and hasn't yet reached
        its recovery timeout -- the caller should treat this exactly
        like a failed call, without ever touching the network."""
        with self._lock:
            state = self._current_state_locked()
            if state is CircuitState.OPEN:
                elapsed = time.monotonic() - (self._opened_at or 0.0)
                raise CircuitOpenError(self.name, max(0.0, self.recovery_timeout - elapsed))
            if state is CircuitState.HALF_OPEN and self._state is not CircuitState.HALF_OPEN:
                self._state = CircuitState.HALF_OPEN

    def record_success(self) -> None:
        with self._lock:
            self._state = CircuitState.CLOSED
            self._consecutive_failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._state is CircuitState.HALF_OPEN or self._consecutive_failures >= self.failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = time.monotonic()
