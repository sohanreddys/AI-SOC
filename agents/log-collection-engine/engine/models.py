"""Shared event model for every collector.

Every collector — regardless of source — emits a `NormalizedEvent`. This is the
single contract the rest of the SOC pipeline (stream processor, detection
engine, ML scorer) depends on. As long as every collector fills this shape,
none of those downstream stages need to know whether an event came from
`log stream`, tshark, or a `watchdog` filesystem callback.
"""

from __future__ import annotations

import enum
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any


class EventType(str, enum.Enum):
    PROCESS_START = "process_start"
    PROCESS_STOP = "process_stop"
    NETWORK_CONNECTION_OPEN = "network_connection_open"
    NETWORK_CONNECTION_CLOSE = "network_connection_close"
    PACKET_SUMMARY = "packet_summary"
    ZEEK_CONN = "zeek_conn"
    ZEEK_DNS = "zeek_dns"
    ZEEK_HTTP = "zeek_http"
    ZEEK_SSL = "zeek_ssl"
    FILE_CREATED = "file_created"
    FILE_MODIFIED = "file_modified"
    FILE_DELETED = "file_deleted"
    FILE_MOVED = "file_moved"
    UNIFIED_LOG = "unified_log"
    AUTH_EVENT = "auth_event"
    CRASH_REPORT = "crash_report"
    COLLECTOR_ERROR = "collector_error"
    COLLECTOR_HEARTBEAT = "collector_heartbeat"


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class NormalizedEvent:
    source: str
    event_type: EventType
    timestamp_utc: str
    host_id: str
    severity: Severity = Severity.INFO
    data: dict[str, Any] = field(default_factory=dict)
    raw: str | None = None
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    ingested_at: float = field(default_factory=time.time)

    def to_json(self) -> str:
        payload = asdict(self)
        payload["event_type"] = self.event_type.value
        payload["severity"] = self.severity.value
        return json.dumps(payload, default=str, separators=(",", ":"))
