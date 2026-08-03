"""ResilientConsumer -- the base every pipeline-stage adapter runs on
top of (see adapters/pipeline_stage.py). Consumer groups give horizontal
scalability for free (two processes with the same `group.id` split a
topic's partitions automatically -- add a third replica, Kafka
rebalances, no code change); everything else in this module is about
making one partition's processing *safe* to retry, redeliver, and pause.

Design decision — manual offset commit, after processing succeeds, not
before and not on a timer: `enable.auto.commit=False` plus an explicit
`consumer.commit()` call only once a message's handler has returned
successfully (and, for stages that produce to a next topic, only after
that produce is confirmed) is what makes this at-least-once rather than
at-most-once. Auto-commit (Kafka's default) commits on a timer
regardless of whether processing finished -- a crash between "offset
auto-committed" and "message actually processed" silently loses that
event, which is exactly the failure mode a security telemetry pipeline
can't accept. At-least-once means the same message can be redelivered
after a crash-and-restart; `dedup.py`'s DedupGate is what makes
redelivery safe rather than merely tolerated.

Design decision — retry topic re-delivery via a `not_before_ms` header
and pause/sleep, not a second Kafka cluster feature: Kafka has no native
per-message delay/scheduling. The standard production pattern (the one
Uber and Confluent's own examples use) is a single retry topic per
stage, re-produced to on transient failure with an incremented
`x-retry-count` and a `x-not-before-ms` computed via exponential
backoff, consumed by the *same* consumer group alongside the main topic.
When a retry message's `not_before_ms` hasn't arrived yet, this consumer
pauses that message's partition and sleeps in short slices (checking
`should_stop` between them, the same responsiveness pattern
`endpoint-telemetry-framework/etf/esf_client.py`'s
`_sleep_responsively()` already uses) rather than busy-polling or
blocking forever.

Design decision — backpressure via an explicit `pressure_probe`
callback, not implicit "just don't poll faster than you process": a
synchronous poll -> process -> commit loop is already naturally
rate-limited by its own processing time, which is real backpressure and
this consumer relies on it as the baseline. But a stage's `process_fn`
often hands work to something with its *own* queue one layer down (a
downstream produce buffer, `TelemetrySink`'s bounded queue in the
collector bridge) that can back up independently of how fast this loop
calls poll(). `pressure_probe()` (returns True when downstream is
saturated) is the seam for that: when it's true, this consumer pauses
its assigned partitions (stops pulling more work) and resumes once the
probe clears, the same "stop pulling until the queue drains" contract
`ETF`'s own `TelemetrySink` enforces one layer down via `queue.Full`.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Callable, Protocol

from confluent_kafka import Consumer, KafkaException, TopicPartition

from .config import KafkaSettings, load_settings
from .models import (
    HEADER_NOT_BEFORE_MS,
    HEADER_ORIGIN_TOPIC,
    HEADER_RETRY_COUNT,
    StreamEvent,
    from_kafka_message,
)
from .producer import IdempotentProducer

logger = logging.getLogger("streaming_sdk.consumer")


class DedupGuard(Protocol):
    def is_duplicate(self, event: StreamEvent) -> bool: ...


class ProcessResult:
    """What a stage's process_fn returns -- explicit outcome instead of
    exceptions-for-control-flow, so "this event doesn't apply, move on"
    (SKIP) is distinguishable from "processing failed, retry it"
    (RETRYABLE) without relying on exception type."""

    __slots__ = ("kind", "output_value")

    def __init__(self, kind: str, output_value: dict | None = None) -> None:
        self.kind = kind
        self.output_value = output_value

    @classmethod
    def ok(cls, output_value: dict | None = None) -> "ProcessResult":
        return cls("ok", output_value)

    @classmethod
    def skip(cls) -> "ProcessResult":
        return cls("skip")


class Retryable(Exception):
    """A stage's process_fn raises this for a transient failure it wants
    retried (a downstream call timed out, a temporary resource
    conflict). Any other exception is treated as non-retryable and goes
    straight to the DLQ -- see _handle_failure()."""


@dataclass
class RetryPolicy:
    max_retries: int = 5
    base_backoff_ms: int = 1000
    max_backoff_ms: int = 60_000

    def backoff_ms(self, retry_count: int) -> int:
        return min(self.base_backoff_ms * (2**retry_count), self.max_backoff_ms)


class ResilientConsumer:
    def __init__(
        self,
        topic: str,
        retry_topic: str,
        dlq_topic: str,
        group_id: str,
        process_fn: Callable[[StreamEvent], ProcessResult],
        producer: IdempotentProducer,
        next_topic: str | None = None,
        settings: KafkaSettings | None = None,
        retry_policy: RetryPolicy | None = None,
        dedup: DedupGuard | None = None,
        pressure_probe: Callable[[], bool] | None = None,
        poll_timeout: float = 1.0,
    ) -> None:
        self.topic = topic
        self.retry_topic = retry_topic
        self.dlq_topic = dlq_topic
        self.next_topic = next_topic
        self.process_fn = process_fn
        self.producer = producer
        self.retry_policy = retry_policy or RetryPolicy()
        self.dedup = dedup
        self.pressure_probe = pressure_probe
        self.poll_timeout = poll_timeout

        settings = settings or load_settings()
        config = settings.to_common_config()
        config.update(
            {
                "group.id": group_id,
                "enable.auto.commit": False,
                "auto.offset.reset": "earliest",
                "client.id": f"{settings.client_id_prefix}-{group_id}",
            }
        )
        self._consumer = Consumer(config)
        self._consumer.subscribe([topic, retry_topic])
        self._paused = False
        self._stop_event_check: Callable[[], bool] = lambda: False

    def run(self, should_stop: Callable[[], bool]) -> None:
        self._stop_event_check = should_stop
        try:
            while not should_stop():
                self._maybe_apply_backpressure()
                msg = self._consumer.poll(self.poll_timeout)
                if msg is None:
                    continue
                if msg.error():
                    logger.error("consumer error: %s", msg.error())
                    continue
                self._handle_message(msg)
        finally:
            self._consumer.close()

    def _maybe_apply_backpressure(self) -> None:
        if self.pressure_probe is None:
            return
        saturated = self.pressure_probe()
        if saturated and not self._paused:
            assignment = self._consumer.assignment()
            if assignment:
                self._consumer.pause(assignment)
                self._paused = True
                logger.warning("consumer group paused (downstream saturated): topic=%s", self.topic)
        elif not saturated and self._paused:
            assignment = self._consumer.assignment()
            if assignment:
                self._consumer.resume(assignment)
            self._paused = False
            logger.info("consumer group resumed: topic=%s", self.topic)

    def _handle_message(self, msg) -> None:
        event = from_kafka_message(msg)

        if msg.topic() == self.retry_topic and not self._wait_until_due(msg, event):
            return  # stop() was called mid-wait; don't commit, let it redeliver

        if self.dedup is not None and self.dedup.is_duplicate(event):
            logger.debug("dropping duplicate event %s on %s", event.event_id, self.topic)
            self._commit(msg)
            return

        try:
            result = self.process_fn(event)
        except Retryable as exc:
            self._handle_failure(event, exc, msg)
            self._commit(msg)
            return
        except Exception as exc:  # noqa: BLE001 - non-retryable by policy, straight to DLQ
            self.producer.send_to_dlq(self.dlq_topic, event, exc, origin_topic=self.topic)
            self._commit(msg)
            return

        if result.kind == "ok" and self.next_topic and result.output_value is not None:
            from .models import new_event

            out_event = new_event(key=event.key, value=result.output_value, origin_topic=self.topic)
            self.producer.produce(self.next_topic, out_event)
            self.producer.raise_if_delivery_errors()

        self._commit(msg)

    def _wait_until_due(self, msg, event: StreamEvent) -> bool:
        """Returns False if the wait was interrupted by should_stop()
        (caller must not commit, so the message redelivers on restart);
        True once the message's backoff window has elapsed."""
        not_before = event.not_before_ms
        while not_before and int(time.time() * 1000) < not_before:
            if self._stop_event_check():
                return False
            remaining_s = max(0.0, (not_before - int(time.time() * 1000)) / 1000.0)
            time.sleep(min(remaining_s, 0.5))
        return True

    def _handle_failure(self, event: StreamEvent, exc: Exception, msg) -> None:
        retry_count = event.retry_count
        if retry_count >= self.retry_policy.max_retries:
            self.producer.send_to_dlq(self.dlq_topic, event, exc, origin_topic=self.topic)
            return

        backoff = self.retry_policy.backoff_ms(retry_count)
        not_before = int(time.time() * 1000) + backoff
        retried = (
            event.with_header(HEADER_RETRY_COUNT, str(retry_count + 1))
            .with_header(HEADER_NOT_BEFORE_MS, str(not_before))
            .with_header(HEADER_ORIGIN_TOPIC, self.topic)
        )
        self.producer.produce(self.retry_topic, retried, flush=True)
        logger.warning(
            "event %s failed (%s), retry %d/%d scheduled in %dms",
            event.event_id, exc, retry_count + 1, self.retry_policy.max_retries, backoff,
        )

    def _commit(self, msg) -> None:
        tp = TopicPartition(msg.topic(), msg.partition(), msg.offset() + 1)
        try:
            self._consumer.commit(offsets=[tp], asynchronous=False)
        except KafkaException as exc:
            logger.error("commit failed for %s[%d]@%d: %s", msg.topic(), msg.partition(), msg.offset(), exc)
