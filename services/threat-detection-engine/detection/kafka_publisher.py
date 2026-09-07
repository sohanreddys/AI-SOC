"""File 14: publishes each real `Detection` to Kafka alongside the
existing `RotatingJSONLWriter` file output -- never instead of it.

Wire format is deliberately NOT a wrapped envelope: the Kafka message
*value* is exactly `detection.to_json()`, the same bytes that already go
into `detections.jsonl`. This is not a simplification made for this
file's convenience -- it's what `soar-engine`'s own `KafkaDetectionSource`
(File 13, `soar_engine/detection_source.py`) already expects: it decodes
the raw message value directly as the `detection` field of its own
`DetectionEvent` envelope, with no unwrapping step. `event_id`/
`event_type`/`occurred_at`/`source`/`schema_version` are consumer-side
constructs there (derived from content or computed at consume time), not
fields serialized on the wire by any producer, file or Kafka -- so
producer and consumer are already schema-compatible by construction, no
adapter needed. The one piece of identity metadata that does cross the
wire outside the message body is the `x-event-id` Kafka header, set here
to the detection's own `detection_id` -- matching both
`KafkaDetectionSource`'s own header-priority lookup and
`kafka-streaming-layer/streaming_sdk/models.py`'s `HEADER_EVENT_ID`
convention (reused as a value, not imported -- see that service's own
per-service-isolation note, unchanged by this file).

Design decision -- no `streaming_sdk` import, no second Kafka client
choice: mirrors `soar_engine/detection_source.py`'s own lazy
`confluent_kafka` import (only touched when Kafka is actually enabled),
same client library kafka-streaming-layer already standardized on.

Design decision -- Kafka publish is best-effort, additive, and can never
turn a successful file write into a failure: `DetectionEngine._process_line`
(engine.py) calls `sink.write(detection)` first (unchanged, still the
authoritative, already-crash-on-failure path this project has always
had) and only then, if configured, `publisher.publish(detection)` inside
its own try/except -- a Kafka outage degrades to "this detection didn't
also reach Kafka this time," never "the detection engine's main loop
died" and never "the file write silently didn't happen either."
"""

from __future__ import annotations

import logging
from typing import Any, Protocol

from .models import Detection

logger = logging.getLogger("detection.kafka_publisher")

# Matches kafka-streaming-layer/streaming_sdk/topics.py's DETECTIONS
# topic name and streaming_sdk/models.py's HEADER_EVENT_ID header-key
# convention exactly (values reused, not imported -- see module
# docstring), and soar_engine/detection_source.py's own
# KAFKA_DEFAULT_TOPIC/HEADER_EVENT_ID constants on the consuming side.
DEFAULT_TOPIC = "aisoc.detections.events"
HEADER_EVENT_ID = "x-event-id"


class _KafkaProducerLike(Protocol):
    """The exact subset of confluent_kafka.Producer's real interface
    this module needs -- a fake test double only has to implement these
    three methods, no confluent-kafka dependency required to unit-test
    KafkaDetectionPublisher's own message-construction/error-handling
    logic. Matches the same pattern soar_engine/detection_source.py
    already established for its consumer-side fakes."""

    def produce(self, topic: str, key: bytes, value: bytes, headers: list[tuple[str, bytes]], on_delivery: Any = None) -> None: ...
    def poll(self, timeout: float) -> int: ...
    def flush(self, timeout: float = 10.0) -> int: ...


def _build_real_producer(bootstrap_servers: str, client_id: str) -> _KafkaProducerLike:
    try:
        import confluent_kafka
    except ImportError as exc:
        raise RuntimeError(
            "Kafka publishing is enabled but the confluent-kafka package is not installed -- "
            "add it to requirements.txt or disable Kafka publishing"
        ) from exc
    return confluent_kafka.Producer({"bootstrap.servers": bootstrap_servers, "client.id": client_id})


class KafkaDetectionPublisher:
    """Publishes one Detection at a time. `publish()` is fire-and-forget
    from the caller's perspective (matching confluent-kafka's own
    asynchronous produce()/delivery-callback model, per Step 5's
    explicit instruction to use "the actual confluent-kafka delivery
    callback/future semantics already used elsewhere in the repository"
    -- see kafka-streaming-layer/streaming_sdk/producer.py's
    IdempotentProducer for that same pattern) -- a delivery failure is
    reported asynchronously via the delivery callback, logged safely,
    and never raised back into the caller's stack, since by the time the
    broker acks or rejects the message the original publish() call has
    already returned."""

    def __init__(
        self, *, bootstrap_servers: str, topic: str = DEFAULT_TOPIC,
        client_id: str = "threat-detection-engine", producer: _KafkaProducerLike | None = None,
    ) -> None:
        self._topic = topic
        self._producer = producer if producer is not None else _build_real_producer(bootstrap_servers, client_id)
        self.delivered_count = 0
        self.failed_count = 0

    def publish(self, detection: Detection) -> None:
        # Message key = the detection's own stable detection_id (Step 2:
        # "Kafka message key should preferably be the stable detection
        # ID") -- every redelivery/republish of the same logical
        # detection routes to the same partition. Message value =
        # detection.to_json() unchanged, the exact same bytes already
        # written to detections.jsonl -- see module docstring for why no
        # wrapping envelope is added. Headers carry only the same
        # detection_id, under x-event-id -- never anything else, and
        # certainly never a credential: a Detection has no
        # credential-shaped fields by construction (category/severity/
        # host/user/process/etc., confirmed by inspecting models.py), so
        # there is nothing sensitive here to accidentally leak.
        key = detection.detection_id.encode("utf-8")
        value = detection.to_json().encode("utf-8")
        headers = [(HEADER_EVENT_ID, key)]
        try:
            self._producer.produce(self._topic, key=key, value=value, headers=headers, on_delivery=self._on_delivery)
            # Non-blocking -- services any already-completed delivery
            # callbacks without waiting for THIS message's own ack, so a
            # slow/unavailable broker degrades the publish rate rather
            # than blocking the detection loop on every single message.
            self._producer.poll(0)
        except BufferError:
            # confluent-kafka's own local queue is full (producer can't
            # keep up with broker acks) -- safe logging only, never the
            # detection content, never crashes the caller.
            logger.warning("Kafka producer queue full, dropping this publish attempt for one detection (file write already succeeded)")
            self.failed_count += 1
        except Exception:
            logger.exception("failed to publish detection to Kafka (file write already succeeded) -- continuing")
            self.failed_count += 1

    def _on_delivery(self, err: Any, _msg: Any) -> None:
        # The real confluent-kafka delivery callback -- invoked later,
        # asynchronously, when the broker actually acks or rejects the
        # message (via poll()/flush()), never inline with produce()
        # itself. Never logs the message value/detection content --
        # only a safe error-type description, matching this project's
        # established _safe_error()/redaction conventions elsewhere
        # (soar_engine/worker.py, soar_engine/bootstrap.py).
        if err is not None:
            self.failed_count += 1
            logger.warning("Kafka delivery failed for a detection publish: %s", type(err).__name__)
        else:
            self.delivered_count += 1

    def flush(self, timeout: float = 10.0) -> int:
        """Blocks until all outstanding produce() calls have been
        acked/failed, or the timeout elapses -- call at shutdown so a
        clean exit doesn't silently drop in-flight publishes. Returns
        the number of messages still outstanding (0 means everything was
        delivered or definitively failed before the timeout)."""
        return self._producer.flush(timeout)
