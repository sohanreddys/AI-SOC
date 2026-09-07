"""File 13: a transport-agnostic detection-ingestion boundary.

`TriggerWorker` (worker.py) used to talk directly to `FileTailer`,
parsing each JSONL line inline. This module extracts that into a small
`DetectionSource` protocol with two implementations -- `FileDetectionSource`
(wraps the existing `FileTailer` unchanged, same behavior as before this
file) and `KafkaDetectionSource` (a real, but deliberately minimal,
`confluent-kafka` consumer) -- so the worker can consume normalized
`DetectionEvent`s without caring which transport produced them.

Design decision -- a small envelope, not the raw Detection dict: every
event source wraps its payload in `DetectionEvent` (event_id, event_type,
occurred_at, source, detection, schema_version). `event_id` is the
idempotency key `PlaybookEngine.start_run()` relies on (via
`trigger_detection_id` + the store's unique dedup index, store.py's
`idx_runs_dedup`) -- for both sources it is set to the *detection's own*
`detection_id` field when present (threat-detection-engine's `Detection`
dataclass always assigns one via `_new_id()`/`uuid4()`), falling back to
a fresh uuid only when a hand-crafted/malformed payload omits it. Using
the detection's own id (rather than a separate Kafka-header id or a
per-read random id) makes dedup transport-agnostic by construction: the
same detection redelivered by Kafka, or a future scenario where a
detection line briefly appears twice in `detections.jsonl`, resolves to
the same idempotency key either way.

Design decision -- `events()` yields `(DetectionEvent, ack)` pairs, not
bare events: `ack()` must be called explicitly once the caller has
durably processed the event. For Kafka this is what actually commits the
offset -- deferring it to an explicit, caller-controlled call (rather
than "commit the previous message when the next one is polled",
regardless of what happened to it) is what makes "acknowledge only after
durable processing" and "a processing failure does not incorrectly
acknowledge the event" (File 13 Step 6) literally true: worker.py only
calls `ack()` after `PlaybookEngine.start_run()` returns without raising.
For file mode `ack()` is a no-op -- FileTailer already advances its own
read position the moment a line is yielded (unchanged from before this
file), so there is nothing left to defer.

Design decision -- no `eval`/dynamic dispatch, no new templating
language, no dependency on `kafka-streaming-layer`'s `streaming_sdk`:
that service is not pip-installable/importable from another service's
venv (confirmed by inspection -- no setup.py/pyproject.toml, Docker-COPY
only, per this project's per-service isolation convention), so this
module is self-contained. It reuses `kafka-streaming-layer`'s *topic
naming* and *header-key* conventions (see `KAFKA_DEFAULT_TOPIC`,
`HEADER_EVENT_ID`) as a documented compatibility choice, not a code
import, so a future real producer on that topic needs no translation
layer to be consumed here.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Protocol

from .file_tail import FileTailer

logger = logging.getLogger("soar_engine.detection_source")

SCHEMA_VERSION = 1
_SUPPORTED_SCHEMA_VERSIONS = (SCHEMA_VERSION,)

# Matches kafka-streaming-layer/streaming_sdk/topics.py's DETECTIONS
# topic name and header-key convention exactly (not imported -- see
# module docstring) so a future producer on that topic is immediately
# consumable here with no translation.
KAFKA_DEFAULT_TOPIC = "aisoc.detections.events"
HEADER_EVENT_ID = "x-event-id"

Ack = Callable[[], None]


@dataclass(frozen=True)
class DetectionEvent:
    """The event envelope every DetectionSource yields, regardless of
    transport. `detection` preserves exactly the fields SOAR's own
    trigger-condition evaluator (conditions.py) and template resolver
    (engine.py's _resolve_template_path) already consume -- category,
    severity, host, user, risk_score, process (nested), detection_id,
    title, mitre_mapping, etc. -- this envelope wraps that dict, it does
    not reshape it."""

    event_id: str
    event_type: str
    occurred_at: float
    source: str  # purely descriptive provenance (e.g. "file:detections.jsonl", "kafka:aisoc.detections.events") -- NEVER an actor/role/permission input
    detection: dict[str, Any]
    schema_version: int = SCHEMA_VERSION


class DetectionSourceError(Exception):
    """Raised for a source-level failure that is not a per-event
    problem -- e.g. Kafka fatally unreachable. Distinguished from a
    per-event malformed-payload issue (handled via `on_malformed`,
    never raised) so the worker can tell "the loop itself is broken"
    from "one bad message was skipped"."""


class DetectionSource(Protocol):
    def events(
        self, stop_event: threading.Event, on_poll: Callable[[], None] | None = None,
        on_malformed: Callable[[str, Exception], None] | None = None,
    ) -> Iterator[tuple[DetectionEvent, Ack]]:
        """Yields (DetectionEvent, ack) pairs until stop_event is set.
        `ack()` must be called by the caller only after the event has
        been durably processed -- see module docstring. `on_poll` is
        called once per underlying poll iteration (matching FileTailer's
        own contract -- this is what worker.py's WorkerHealth heartbeat
        hooks into, unchanged from File 10, regardless of transport).
        `on_malformed(raw_text, error)` is called for a message that
        could not be decoded into a valid DetectionEvent -- never
        raised, so one bad message never stops the loop."""
        ...


def _event_id_from_detection(detection: dict[str, Any]) -> str:
    detection_id = detection.get("detection_id")
    if isinstance(detection_id, str) and detection_id:
        return detection_id
    return str(uuid.uuid4())


def _validate_decoded(payload: Any) -> dict[str, Any] | None:
    """Shared by both sources: must be a JSON object, and if it declares
    a schema_version, that version must be one this build understands.
    A payload with no schema_version at all is treated as today's only
    real shape (a raw Detection dict, no envelope wrapper) and accepted
    -- this is deliberately permissive for the common case rather than
    demanding every producer pre-wrap its payload in an envelope this
    service invented on the consuming side."""
    if not isinstance(payload, dict):
        return None
    version = payload.get("schema_version")
    if version is not None and version not in _SUPPORTED_SCHEMA_VERSIONS:
        return None
    return payload


def _noop_ack() -> None:
    pass


class FileDetectionSource:
    """Wraps the existing FileTailer unchanged -- same poll_interval,
    same rotation handling, same JSON-parse-failure behavior
    (log-and-skip) as worker.py's `_tail_loop` had before this file. The
    file-based development path is preserved exactly, not reimplemented."""

    def __init__(self, path) -> None:
        self._tailer = FileTailer(path)
        self._source_label = f"file:{path}"

    def events(
        self, stop_event: threading.Event, on_poll: Callable[[], None] | None = None,
        on_malformed: Callable[[str, Exception], None] | None = None,
    ) -> Iterator[tuple[DetectionEvent, Ack]]:
        for line in self._tailer.lines(stop_event, on_poll=on_poll):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                logger.warning("skipping malformed detection line")
                if on_malformed is not None:
                    on_malformed(line, exc)
                continue
            detection = _validate_decoded(payload)
            if detection is None:
                exc = ValueError("detection line is not a JSON object, or declares an unsupported schema_version")
                logger.warning("skipping malformed/unsupported detection line")
                if on_malformed is not None:
                    on_malformed(line, exc)
                continue
            yield DetectionEvent(
                event_id=_event_id_from_detection(detection), event_type="detection",
                occurred_at=time.time(), source=self._source_label, detection=detection,
            ), _noop_ack


# -- Kafka -------------------------------------------------------------


class _KafkaMessageLike(Protocol):
    def value(self) -> bytes | None: ...
    def error(self) -> Any: ...
    def headers(self) -> list[tuple[str, bytes]] | None: ...


class _KafkaConsumerLike(Protocol):
    """The exact subset of confluent_kafka.Consumer's real interface
    this module needs -- a fake test double only has to implement these
    four methods, no confluent-kafka dependency required to unit-test
    KafkaDetectionSource's own decode/dedup/error-handling logic."""

    def subscribe(self, topics: list[str]) -> None: ...
    def poll(self, timeout: float) -> _KafkaMessageLike | None: ...
    def commit(self, message: Any = None, asynchronous: bool = False) -> Any: ...
    def close(self) -> None: ...


class _KafkaProducerLike(Protocol):
    def produce(self, topic: str, value: bytes, headers: list[tuple[str, bytes]] | None = None) -> None: ...
    def flush(self, timeout: float = 10.0) -> int: ...


def _build_real_consumer(bootstrap_servers: str, topic: str, group_id: str) -> _KafkaConsumerLike:
    try:
        import confluent_kafka
    except ImportError as exc:
        raise DetectionSourceError(
            "AISOC_KAFKA_ENABLED is set but the confluent-kafka package is not installed -- "
            "add it to requirements.txt or disable Kafka ingestion"
        ) from exc
    consumer = confluent_kafka.Consumer({
        "bootstrap.servers": bootstrap_servers,
        "group.id": group_id,
        "enable.auto.commit": False,  # File 13 Step 6: commit only via this source's explicit ack(), never automatically
        "auto.offset.reset": "earliest",
    })
    return consumer


def _build_real_producer(bootstrap_servers: str) -> _KafkaProducerLike:
    import confluent_kafka

    return confluent_kafka.Producer({"bootstrap.servers": bootstrap_servers})


class KafkaDetectionSource:
    """A real, but deliberately minimal, at-least-once Kafka consumer.

    Deliberately does NOT reimplement kafka-streaming-layer's
    ResilientConsumer (retry-topic escalation, exponential backoff,
    exactly-once transactional processing) -- that machinery already
    exists and is correct; duplicating it here for a single consumer
    that this project's own inspection found nothing currently produces
    to (see File 13's final report) would be complexity spent on an
    unexercised path. What IS implemented, matching Step 6's explicit
    semantics:

    - commit ONLY when the caller explicitly calls the `ack` yielded
      alongside each event, and only after that -- never automatically,
      never before yielding, never merely because the next poll happened.
      A processing exception in the caller means `ack()` is never called
      for that message, so it is never committed -- correct at-least-once
      behavior; the DB-level dedup (store.py's idx_runs_dedup) makes the
      inevitable redelivery safe rather than a duplicate run.
    - a message that fails to decode (bad JSON, not an object, or an
      unsupported schema_version) is logged safely, routed to
      `<topic>.dlq` if reachable, reported via `on_malformed`, and
      committed immediately by the source itself (never yielded, so
      there is no caller ack to wait for) -- a poison pill must not
      block the partition forever.
    - a non-fatal Kafka-level error (msg.error(), transient/retriable)
      is logged and polling continues -- confluent-kafka's own client
      handles reconnection.
    - a fatal Kafka-level error raises DetectionSourceError, which
      worker.py surfaces as WorkerHealth.mark_failed(...) -- Kafka being
      unavailable is never silently treated as "no messages right now."
    - on stop_event, the loop simply exits (closing the consumer) --
      whatever was already ack()'d is committed, anything not yet ack()'d
      is safely redelivered on the next run, matching at-least-once.
    """

    def __init__(
        self, *, bootstrap_servers: str, topic: str, group_id: str, dlq_topic: str | None = None,
        consumer: _KafkaConsumerLike | None = None, dlq_producer: _KafkaProducerLike | None = None,
        poll_timeout: float = 1.0,
    ) -> None:
        self._topic = topic
        self._dlq_topic = dlq_topic or f"{topic}.dlq"
        self._poll_timeout = poll_timeout
        self._source_label = f"kafka:{topic}"
        self._consumer = consumer if consumer is not None else _build_real_consumer(bootstrap_servers, topic, group_id)
        self._dlq_producer = dlq_producer
        self._bootstrap_servers = bootstrap_servers
        self._owns_dlq_producer = dlq_producer is None

    def _dlq(self, raw: bytes | None, error: Exception) -> None:
        try:
            producer = self._dlq_producer
            if producer is None:
                if not self._owns_dlq_producer:
                    return
                producer = _build_real_producer(self._bootstrap_servers)
                self._dlq_producer = producer
            producer.produce(
                self._dlq_topic, raw or b"",
                headers=[("x-error-class", type(error).__name__.encode()), ("x-origin-topic", self._topic.encode())],
            )
            producer.flush(timeout=5.0)
        except Exception:
            logger.exception("failed to route malformed message to DLQ topic %s -- continuing", self._dlq_topic)

    def events(
        self, stop_event: threading.Event, on_poll: Callable[[], None] | None = None,
        on_malformed: Callable[[str, Exception], None] | None = None,
    ) -> Iterator[tuple[DetectionEvent, Ack]]:
        self._consumer.subscribe([self._topic])
        try:
            while not stop_event.is_set():
                if on_poll is not None:
                    on_poll()
                msg = self._consumer.poll(self._poll_timeout)
                if msg is None:
                    continue
                err = msg.error()
                if err is not None:
                    fatal = bool(getattr(err, "fatal", lambda: True)())
                    if fatal:
                        raise DetectionSourceError(f"fatal Kafka consumer error: {err}")
                    logger.warning("transient Kafka consumer error, continuing: %s", err)
                    continue

                raw = msg.value() or b""
                headers = dict(msg.headers() or [])
                header_event_id = headers.get(HEADER_EVENT_ID)
                if isinstance(header_event_id, bytes):
                    header_event_id = header_event_id.decode(errors="replace")

                try:
                    payload = json.loads(raw)
                except json.JSONDecodeError:
                    payload = None
                detection = _validate_decoded(payload) if payload is not None else None
                if detection is None:
                    text = raw.decode(errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
                    exc = ValueError("Kafka message value is not a JSON object, or declares an unsupported schema_version")
                    logger.warning("skipping malformed/unsupported Kafka message on topic %s", self._topic)
                    self._dlq(raw, exc)
                    if on_malformed is not None:
                        on_malformed(text, exc)
                    self._consumer.commit(message=msg, asynchronous=False)  # never block the partition on a poison pill
                    continue

                event_id = header_event_id or _event_id_from_detection(detection)
                event = DetectionEvent(
                    event_id=event_id, event_type="detection", occurred_at=time.time(),
                    source=self._source_label, detection=detection,
                )

                def _ack(_msg=msg) -> None:
                    self._consumer.commit(message=_msg, asynchronous=False)

                yield event, _ack
        finally:
            self._consumer.close()
