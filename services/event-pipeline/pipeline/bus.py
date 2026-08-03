# Fan-out pub/sub over asyncio.Queue, in-process. Each subscriber gets its
# own bounded queue holding references to the same immutable Event objects
# (never copies), so fan-out cost is O(subscribers) pointers per event, not
# O(subscribers) event copies. Bounded queues are the memory-efficiency
# mechanism: a queue can never grow past `maxsize`, so a slow or stalled
# consumer cannot make the process's memory grow without limit the way an
# unbounded queue (or a plain list) would under sustained load.
#
# Two backpressure policies, chosen per subscriber at subscribe() time:
#   - "drop_oldest" (default): once full, evict the oldest queued event to
#     make room. Appropriate for consumers where only recent state matters
#     (the live WebSocket broadcaster, rolling metrics) — a dashboard cares
#     about what's happening now, not a backlog from ten seconds ago.
#   - "block": publish() awaits until space frees up. Appropriate for a
#     consumer that must not silently lose events (the archive sink, which
#     is the durable record) — here backpressure propagates to producers
#     instead of dropping data, which is the correct tradeoff for a sink
#     that's the system of record.
# This mirrors real message-broker semantics (e.g. Kafka consumer lag vs.
# an at-most-once fan-out topic) without needing an external broker for a
# pipeline this size — see README for why no Kafka/Redis.

from __future__ import annotations

import asyncio
from typing import Literal

from .models import BusStats, Event

DropPolicy = Literal["drop_oldest", "block"]


class EventBus:
    def __init__(self, stats: BusStats | None = None) -> None:
        self._subscribers: dict[str, asyncio.Queue[Event]] = {}
        self._drop_policies: dict[str, DropPolicy] = {}
        self.stats = stats or BusStats()

    def subscribe(self, name: str, maxsize: int = 1000, drop_policy: DropPolicy = "drop_oldest") -> "asyncio.Queue[Event]":
        if name in self._subscribers:
            raise ValueError(f"subscriber {name!r} is already registered")
        queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=maxsize)
        self._subscribers[name] = queue
        self._drop_policies[name] = drop_policy
        self.stats.per_subscriber_delivered.setdefault(name, 0)
        self.stats.per_subscriber_dropped.setdefault(name, 0)
        return queue

    def unsubscribe(self, name: str) -> None:
        self._subscribers.pop(name, None)
        self._drop_policies.pop(name, None)

    @property
    def subscriber_names(self) -> tuple[str, ...]:
        return tuple(self._subscribers)

    def queue_depth(self, name: str) -> int:
        return self._subscribers[name].qsize()

    async def publish(self, event: Event) -> None:
        self.stats.published += 1
        # Snapshot: publish() must not fail if a subscriber attaches/detaches
        # mid-iteration. Cheap — subscriber counts are small (a handful).
        for name, queue in list(self._subscribers.items()):
            if self._drop_policies[name] == "block":
                await queue.put(event)
                self.stats.per_subscriber_delivered[name] += 1
                continue
            self._offer_drop_oldest(name, queue, event)

    def _offer_drop_oldest(self, name: str, queue: "asyncio.Queue[Event]", event: Event) -> None:
        try:
            queue.put_nowait(event)
            self.stats.per_subscriber_delivered[name] += 1
            return
        except asyncio.QueueFull:
            pass
        try:
            queue.get_nowait()
            self.stats.dropped += 1
            self.stats.per_subscriber_dropped[name] += 1
        except asyncio.QueueEmpty:
            pass
        try:
            queue.put_nowait(event)
            self.stats.per_subscriber_delivered[name] += 1
        except asyncio.QueueFull:
            # Lost a race against a concurrent publisher for the freed slot.
            # Dropping here (rather than looping) keeps publish() O(1).
            self.stats.dropped += 1
            self.stats.per_subscriber_dropped[name] += 1
