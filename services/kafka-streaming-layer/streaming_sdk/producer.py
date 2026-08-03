"""IdempotentProducer — every producer in this pipeline (collector
bridge, and every stage adapter re-publishing to the next topic) goes
through this, never a bare confluent_kafka.Producer.

Design decision — `enable.idempotence=True` always, not opt-in: this is
what makes a producer-side retry (network blip, broker leader election)
safe -- without it, a retried produce can create a duplicate message on
the topic even though the *logical* event was only produced once.
Idempotence alone caps duplication at "this producer's own retries
within one session"; combined with `acks=all` (every in-sync replica
confirms before the write is acknowledged) it's the standard
"idempotent producer" building block real Kafka exactly-once processing
is built from -- see eos.py for the transactional layer on top that
extends this into full consume-transform-produce exactly-once semantics.

Design decision — `max.in.flight.requests.per.connection=5`, not the
default: idempotence only preserves ordering guarantees for in-flight
requests up to 5 per connection (a librdkafka/Kafka broker constraint,
not an arbitrary choice) -- setting it explicitly rather than trusting
the client default protects this property even if that default changes
in a future librdkafka version.
"""

from __future__ import annotations

import logging
import time

from confluent_kafka import KafkaError, Producer

from .config import KafkaSettings, load_settings
from .models import (
    HEADER_ERROR_CLASS,
    HEADER_ERROR_MESSAGE,
    HEADER_ORIGIN_TOPIC,
    HEADER_PRODUCED_AT_MS,
    StreamEvent,
)

logger = logging.getLogger("streaming_sdk.producer")


class ProduceError(Exception):
    """Raised when a delivery report comes back with a Kafka-level
    error -- distinguished from a Python exception during produce()
    itself so callers can tell "the broker rejected this" apart from
    "the local client couldn't even attempt it" (e.g. serialization)."""


class IdempotentProducer:
    def __init__(self, settings: KafkaSettings | None = None, extra_config: dict | None = None) -> None:
        self.settings = settings or load_settings()
        config = self.settings.to_common_config()
        config.update(
            {
                "enable.idempotence": True,
                "acks": "all",
                "max.in.flight.requests.per.connection": 5,
                "retries": 10,
                "retry.backoff.ms": 200,
                "client.id": f"{self.settings.client_id_prefix}-producer",
            }
        )
        if extra_config:
            config.update(extra_config)
        self._producer = Producer(config)
        self._delivery_errors: list[KafkaError] = []

    def _delivery_callback(self, err: KafkaError | None, msg) -> None:
        if err is not None:
            self._delivery_errors.append(err)
            logger.error("delivery failed for topic=%s key=%s: %s", msg.topic(), msg.key(), err)

    def produce(self, topic: str, event: StreamEvent, flush: bool = False) -> None:
        """Async by default (librdkafka batches internally for
        throughput) -- pass flush=True for the rare caller that needs a
        synchronous "definitely on the broker before I return" guarantee
        (the CLI's replay command, tests). Hot-path producers (the
        collector bridge, every stage adapter) should not flush per
        message; poll_and_flush() below is what they call periodically
        instead.
        """
        self._producer.produce(
            topic=topic,
            key=event.key.encode("utf-8"),
            value=event.serialize_value(),
            headers=event.header_list(),
            callback=self._delivery_callback,
        )
        self._producer.poll(0)  # serve delivery-report callbacks without blocking
        if flush:
            self.flush()

    def poll_and_flush(self, timeout: float = 1.0) -> None:
        """Called periodically (e.g. once per consumer poll loop
        iteration) by anything producing continuously, so librdkafka's
        internal delivery-report queue doesn't grow unbounded between
        explicit flush() calls."""
        self._producer.poll(0)

    def flush(self, timeout: float = 30.0) -> int:
        """Blocks until every produced-but-unacknowledged message is
        either confirmed or has exhausted retries. Returns the number
        still outstanding (0 means everything was delivered)."""
        return self._producer.flush(timeout)

    def raise_if_delivery_errors(self) -> None:
        if self._delivery_errors:
            errors, self._delivery_errors = self._delivery_errors, []
            raise ProduceError(f"{len(errors)} message(s) failed delivery: {errors[0]}")

    def send_to_dlq(self, dlq_topic: str, event: StreamEvent, error: Exception, origin_topic: str) -> None:
        """Routes a message the pipeline could not process (parse
        failure, exhausted retries -- see consumer.py's ResilientConsumer)
        to its stage's dead-letter topic, tagged with enough context
        (origin topic, error class/message, produced-at) for an operator
        to actually diagnose it later without re-deriving what went
        wrong from scratch."""
        dlq_event = event.with_header(HEADER_ORIGIN_TOPIC, origin_topic)
        dlq_event = dlq_event.with_header(HEADER_ERROR_CLASS, type(error).__name__)
        dlq_event = dlq_event.with_header(HEADER_ERROR_MESSAGE, str(error)[:2000])
        if HEADER_PRODUCED_AT_MS not in dlq_event.headers:
            dlq_event = dlq_event.with_header(HEADER_PRODUCED_AT_MS, str(int(time.time() * 1000)))
        self.produce(dlq_topic, dlq_event, flush=True)
        logger.warning(
            "routed event %s from %s to DLQ %s after error: %s",
            event.event_id, origin_topic, dlq_topic, error,
        )

    def close(self) -> None:
        self.flush()
