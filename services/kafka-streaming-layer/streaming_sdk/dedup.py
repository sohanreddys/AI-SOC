"""EventDedupGate -- the idempotent-processing guard that sits in front
of a stage's process_fn (via consumer.py's `dedup` parameter).

Design decision — this exists *in addition to* the idempotent producer
(producer.py) and transactional EOS (eos.py), not instead of them: those
two eliminate Kafka-level duplication (a retried produce creating two
copies of the same message on a topic). They do nothing about
*redelivery* -- at-least-once consumption (ResilientConsumer's manual
commit-after-processing model) means a crash between "processed" and
"committed" replays the same message from Kafka on restart, which is
correct and expected, not a bug to eliminate. What has to be idempotent
is the *processing itself*: if `process_fn` already produced a
downstream event for this `event_id` once, doing it again on redelivery
would double a detection into `threat-detection-engine`, double an
alert into `alert-engine`'s Slack channel, etc. This gate is what makes
"redelivered" and "processed twice" different outcomes.

Design decision — keyed by `event_id`, with the same bounded,
time-windowed `OrderedDict` design as
`endpoint-telemetry-framework/etf/dedup.py`'s `DedupGate`, not a
permanent set: an unbounded dedup cache is exactly the memory-leak class
this project's own `docs/ENTERPRISE_SECURITY_REVIEW.md` found and fixed
in `alert-engine`'s `EscalationManager` -- this module is written not to
repeat that mistake, same as ETF's dedup gate wasn't.
"""

from __future__ import annotations

import logging
import time
from collections import OrderedDict

from .models import StreamEvent

logger = logging.getLogger("streaming_sdk.dedup")


class EventDedupGate:
    def __init__(self, window_seconds: float = 3600.0, max_tracked: int = 100_000) -> None:
        self._window_seconds = window_seconds
        self._max_tracked = max_tracked
        self._seen: OrderedDict[str, float] = OrderedDict()
        self.duplicate_count = 0
        self.unique_count = 0

    def is_duplicate(self, event: StreamEvent) -> bool:
        event_id = event.event_id
        if not event_id:
            # No event_id at all (a hand-crafted message bypassing
            # new_event()) -- can't dedup what has no identity; let it
            # through rather than silently dropping real data.
            return False

        now = time.monotonic()
        self._evict_expired(now)

        seen_at = self._seen.get(event_id)
        if seen_at is not None and (now - seen_at) < self._window_seconds:
            self.duplicate_count += 1
            return True

        self._seen[event_id] = now
        self._seen.move_to_end(event_id)
        self.unique_count += 1
        self._evict_over_capacity()
        return False

    def _evict_expired(self, now: float) -> None:
        while self._seen:
            oldest_id, oldest_at = next(iter(self._seen.items()))
            if (now - oldest_at) < self._window_seconds:
                break
            del self._seen[oldest_id]

    def _evict_over_capacity(self) -> None:
        while len(self._seen) > self._max_tracked:
            self._seen.popitem(last=False)
