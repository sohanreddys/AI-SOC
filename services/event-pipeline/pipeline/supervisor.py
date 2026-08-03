# "Continuous monitoring" means the pipeline as a whole must keep running
# even if one producer or consumer crashes — a bug in, say, JSON parsing
# for one upstream file shouldn't take down the WebSocket broadcaster or
# any other producer. Each registered task runs under its own supervised
# loop: on an unhandled exception it's logged and restarted after an
# exponential backoff (capped at `restart_backoff_max_seconds`), and the
# backoff resets once a task has stayed up longer than the max backoff —
# a task that's been healthy for a while shouldn't inherit a long delay
# from an old crash loop.
#
# Shutdown is cooperative and graceful: SIGINT/SIGTERM (or a direct call to
# `request_shutdown()`, used by tests) sets an asyncio.Event, every
# supervised task is cancelled, and `asyncio.gather(..., return_exceptions=
# True)` waits for each one to unwind — which is what lets ArchiveSink's
# `finally: await self._flush()` actually run before the process exits.

from __future__ import annotations

import asyncio
import logging
import signal
import time
from dataclasses import dataclass
from typing import Awaitable, Callable

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class _Runnable:
    name: str
    coro_factory: Callable[[], Awaitable[None]]


class Supervisor:
    def __init__(self, restart_backoff_seconds: float = 1.0, restart_backoff_max_seconds: float = 30.0) -> None:
        self._restart_backoff = restart_backoff_seconds
        self._restart_backoff_max = restart_backoff_max_seconds
        self._runnables: list[_Runnable] = []
        self._shutdown = asyncio.Event()

    def add(self, name: str, coro_factory: Callable[[], Awaitable[None]]) -> None:
        self._runnables.append(_Runnable(name, coro_factory))

    def request_shutdown(self) -> None:
        self._shutdown.set()

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.request_shutdown)
            except NotImplementedError:
                pass  # platforms without loop signal handlers (e.g. Windows)

        tasks = [asyncio.create_task(self._supervise(r), name=r.name) for r in self._runnables]
        logger.info("supervisor: running %d tasks", len(tasks))

        await self._shutdown.wait()
        logger.info("supervisor: shutdown requested, cancelling %d tasks", len(tasks))
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        logger.info("supervisor: all tasks stopped")

    async def _supervise(self, runnable: _Runnable) -> None:
        backoff = self._restart_backoff
        while not self._shutdown.is_set():
            started = time.monotonic()
            try:
                await runnable.coro_factory()
                logger.info("%s: exited cleanly", runnable.name)
                return
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("%s: crashed", runnable.name)

            if self._shutdown.is_set():
                return
            if time.monotonic() - started > self._restart_backoff_max:
                backoff = self._restart_backoff
            logger.warning("%s: restarting in %.1fs", runnable.name, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, self._restart_backoff_max)
