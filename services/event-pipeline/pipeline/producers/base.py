# A producer's contract is just "run forever, publishing to the bus, until
# cancelled." Keeping it this thin (one abstract coroutine) is what lets
# Supervisor treat every producer and consumer identically for restart and
# shutdown purposes — see supervisor.py.

from __future__ import annotations

from abc import ABC, abstractmethod

from ..bus import EventBus


class BaseProducer(ABC):
    name: str

    @abstractmethod
    async def run(self, bus: EventBus) -> None:
        """Publish events to `bus` until the enclosing task is cancelled."""
        raise NotImplementedError
