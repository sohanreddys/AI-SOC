"""StreamEvent -- the Kafka transport envelope.

Design decision — this wraps the existing event payload, it does not
replace its schema: `value` is the exact same JSON dict every stage
already produces today (`NormalizedEvent`/`TelemetryEvent`-shaped for
raw/normalized, `Detection`-shaped for detections, etc.) — Kafka is a
transport upgrade for the pipeline described in
`docs/KAFKA_STREAMING_ARCHITECTURE.md`, not a schema migration. Every
existing consumer of that JSON shape (log-normalization-engine's
parsers, threat-detection-engine's rule/behavior engines) keeps working
unmodified against `event.value`.

Design decision — retry/error metadata lives in Kafka headers, not
inside `value`: headers are cheap to read without deserializing the
payload (a consumer skimming for `x-retry-count` doesn't need to parse
JSON first) and keep the retry/DLQ machinery's bookkeeping cleanly
separate from the business-event schema it's shepherding -- the same
separation `TelemetryEvent.correlation_id` draws between "data about
this event" and "data about how this event is being processed."
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field

HEADER_EVENT_ID = "x-event-id"
HEADER_RETRY_COUNT = "x-retry-count"
HEADER_NOT_BEFORE_MS = "x-not-before-ms"
HEADER_ORIGIN_TOPIC = "x-origin-topic"
HEADER_ERROR_CLASS = "x-error-class"
HEADER_ERROR_MESSAGE = "x-error-message"
HEADER_PRODUCED_AT_MS = "x-produced-at-ms"


@dataclass
class StreamEvent:
    key: str  #: partition key -- host_id at every stage, see topics.py's docstring
    value: dict
    #: Kafka headers as str->bytes, the wire format confluent_kafka uses.
    headers: dict[str, bytes] = field(default_factory=dict)

    @property
    def event_id(self) -> str:
        raw = self.headers.get(HEADER_EVENT_ID)
        return raw.decode("utf-8") if raw else ""

    @property
    def retry_count(self) -> int:
        raw = self.headers.get(HEADER_RETRY_COUNT)
        return int(raw.decode("utf-8")) if raw else 0

    @property
    def not_before_ms(self) -> int:
        raw = self.headers.get(HEADER_NOT_BEFORE_MS)
        return int(raw.decode("utf-8")) if raw else 0

    def with_header(self, key: str, value: str) -> "StreamEvent":
        new_headers = dict(self.headers)
        new_headers[key] = value.encode("utf-8")
        return StreamEvent(key=self.key, value=self.value, headers=new_headers)

    def serialize_value(self) -> bytes:
        return json.dumps(self.value).encode("utf-8")

    def header_list(self) -> list[tuple[str, bytes]]:
        """confluent_kafka's Producer.produce() wants headers as a list
        of (str, bytes) tuples, not a dict."""
        return list(self.headers.items())


def new_event(key: str, value: dict, origin_topic: str | None = None) -> StreamEvent:
    """Constructs a fresh StreamEvent with a new event_id and produced-at
    timestamp -- the entry point for a message's *first* trip through
    the pipeline, before it's ever been retried. Wraps an existing
    payload dict (a NormalizedEvent/TelemetryEvent's own `to_json()`
    output, for example) rather than inventing a new one.
    """
    headers = {
        HEADER_EVENT_ID: str(uuid.uuid4()).encode("utf-8"),
        HEADER_PRODUCED_AT_MS: str(int(time.time() * 1000)).encode("utf-8"),
    }
    if origin_topic:
        headers[HEADER_ORIGIN_TOPIC] = origin_topic.encode("utf-8")
    return StreamEvent(key=key, value=value, headers=headers)


def from_kafka_message(msg) -> StreamEvent:
    """Reconstructs a StreamEvent from a confluent_kafka Message -- the
    consumer-side counterpart to new_event(). `msg.headers()` returns
    None (not an empty list) when a message has no headers at all, which
    a bare `dict(msg.headers())` would raise on.
    """
    value = json.loads(msg.value().decode("utf-8"))
    headers = dict(msg.headers() or [])
    return StreamEvent(key=(msg.key() or b"").decode("utf-8"), value=value, headers=headers)
