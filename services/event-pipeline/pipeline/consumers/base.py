# Every consumer just drains its own queue forever; the bus fan-out (bus.py)
# is what decides which events reach it and under what backpressure policy.
# Declaring `queue_maxsize`/`drop_policy` on the consumer itself (rather than
# centrally) keeps each consumer's memory/durability tradeoff next to the
# code that depends on it — e.g. ArchiveSink declares "block" right where
# its durability requirement is explained.

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod

from ..bus import DropPolicy
from ..models import Event


class BaseConsumer(ABC):
    name: str
    queue_maxsize: int = 1000
    drop_policy: DropPolicy = "drop_oldest"

    @abstractmethod
    async def run(self, queue: "asyncio.Queue[Event]") -> None:
        """Consume events from `queue` until the enclosing task is cancelled."""
        raise NotImplementedError
