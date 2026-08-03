"""TelemetryEvent — the schema every ETF plugin emits.

Deliverable 3 of 5.

Design decision — a strict superset of `log-collection-engine`'s
`NormalizedEvent`, not a redesigned schema: this project's Phase 0
architecture already fixed the downstream contract — `log-normalization-
engine`'s `REGISTRY` (see `services/log-normalization-engine/normalizer/
parsers/__init__.py`) dispatches purely on the top-level `source` string
and reads `data`/`timestamp_utc`/`host_id`/`event_type`/`event_id`/`raw`
directly off the JSON object. `TelemetryEvent.to_json()` emits every one
of those exact keys, unchanged in shape, so the five wrapped plugins
(`process_exec`, `file_activity`, `network_conn`, `unified_log_plugin`,
`auth_log_plugin`) that reuse `macos_unified_log`/`macos_auth_log`/
`process_monitor`/`network_monitor`/`file_monitor` as their `source`
value are normalized by the *existing, unmodified* parser registry —
proving the architecture doc's "everything downstream of raw/*.jsonl is
unchanged" claim rather than just asserting it.

New fields (`correlation_id`, `process_ancestry`, `code_signature`,
`dedup_fingerprint`, `plugin_version`, `platform`, `schema_version`) are
additional top-level keys. `BaseNormalizer.normalize()` only ever reads
the keys it knows about via `dict.get()` — extra keys are inert to it,
never an error — so this is genuinely backward compatible, not merely
described that way.

Design decision — the 7 net-new source values (`launch_agent`,
`launch_daemon`, `scheduled_task`, `login_session`, `app_launch`,
`usb_device`, `wazuh_bridge`) and the correlation module's
`persistence_chain` are NOT in `REGISTRY` yet. They fall through to
`GenericNormalizer` today — a real, disclosed, honestly-degraded state
(the event is still captured, stored, and visible, just without a
source-specific description/MITRE mapping) rather than a silent gap.
Adding matching parsers to log-normalization-engine for these 8 sources
is real, named follow-up work — see `../README.md`'s "Known limitations"
section — not something this schema pretends is already handled.
"""

from __future__ import annotations

import enum
import hashlib
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

SCHEMA_VERSION = 2  # 1 = log-collection-engine's NormalizedEvent; this is its superset


class EventType(str, enum.Enum):
    # -- carried over verbatim from log-collection-engine/engine/models.py --
    # (identical string values are the actual compatibility mechanism —
    # log-normalization-engine's parsers switch on raw_event["event_type"]
    # in a few places, e.g. process_event.py's build_description())
    PROCESS_START = "process_start"
    PROCESS_STOP = "process_stop"
    NETWORK_CONNECTION_OPEN = "network_connection_open"
    NETWORK_CONNECTION_CLOSE = "network_connection_close"
    FILE_CREATED = "file_created"
    FILE_MODIFIED = "file_modified"
    FILE_DELETED = "file_deleted"
    FILE_MOVED = "file_moved"
    UNIFIED_LOG = "unified_log"
    AUTH_EVENT = "auth_event"

    # -- net-new event types for the 7 new telemetry sources + correlation --
    LOGIN_SESSION_OPEN = "login_session_open"
    LOGIN_SESSION_CLOSE = "login_session_close"
    APP_LAUNCH = "app_launch"
    LAUNCH_AGENT_WRITE = "launch_agent_write"
    LAUNCH_AGENT_REMOVE = "launch_agent_remove"
    LAUNCH_DAEMON_WRITE = "launch_daemon_write"
    LAUNCH_DAEMON_REMOVE = "launch_daemon_remove"
    SCHEDULED_TASK_REGISTERED = "scheduled_task_registered"
    SCHEDULED_TASK_REMOVED = "scheduled_task_removed"
    USB_DEVICE_ATTACH = "usb_device_attach"
    USB_DEVICE_DETACH = "usb_device_detach"
    WAZUH_ALERT = "wazuh_alert"
    PERSISTENCE_CHAIN = "persistence_chain"

    # -- framework-internal (not from a plugin's own telemetry) --
    PLUGIN_ERROR = "plugin_error"
    PLUGIN_HEARTBEAT = "plugin_heartbeat"


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Platform(str, enum.Enum):
    DARWIN = "darwin"
    WIN32 = "win32"   # future
    LINUX = "linux"    # future


@dataclass
class ProcessAncestor:
    """One link in a process's parent chain — ESF and its polyfill both
    expose this; not every source can populate it (a psutil poll snapshot
    only sees the current process tree, not lineage back through exited
    parents), so it's always Optional at the TelemetryEvent level."""

    pid: int
    name: str | None = None
    exe: str | None = None


@dataclass
class CodeSignature:
    """Populated when the source can determine it (ESF's real backend
    gets this from the kernel for free via `es_event_exec_t`; the
    polyfill backend derives it with `codesign -dv` on the executable
    path, a real subprocess call, not a stub — see esf_client.py)."""

    signed: bool
    team_id: str | None = None
    identifier: str | None = None
    is_apple_signed: bool = False


@dataclass
class TelemetryEvent:
    # --- fields present in NormalizedEvent (schema_version 1) — unchanged shape ---
    source: str
    event_type: EventType
    timestamp_utc: str
    host_id: str
    severity: Severity = Severity.INFO
    data: dict[str, Any] = field(default_factory=dict)
    raw: str | None = None
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    ingested_at: float = field(default_factory=time.time)

    # --- new in schema_version 2 ---
    schema_version: int = SCHEMA_VERSION
    platform: Platform = Platform.DARWIN
    plugin_version: str = "1.0.0"
    #: Set by PersistenceDetector (or any future correlation module) on
    #: every event in a linked chain — None for an event with no known
    #: correlation. Distinct from event_id: many events can share one
    #: correlation_id.
    correlation_id: str | None = None
    process_ancestry: list[ProcessAncestor] | None = None
    code_signature: CodeSignature | None = None
    #: Computed by dedup.py, not by the emitting plugin — see that
    #: module's docstring for why fingerprinting is a framework-level
    #: concern, not a per-plugin one.
    dedup_fingerprint: str | None = None

    def to_json(self) -> str:
        payload = asdict(self)
        payload["event_type"] = self.event_type.value
        payload["severity"] = self.severity.value
        payload["platform"] = self.platform.value
        if self.process_ancestry is not None:
            payload["process_ancestry"] = [asdict(a) for a in self.process_ancestry]
        if self.code_signature is not None:
            payload["code_signature"] = asdict(self.code_signature)
        return json.dumps(payload, default=str, separators=(",", ":"))

    def fingerprint_input(self) -> str:
        """The string dedup.py hashes to compute dedup_fingerprint.

        Deliberately excludes event_id/ingested_at/dedup_fingerprint
        itself (those are always unique per emission, by construction,
        and would make every fingerprint unique too — defeating dedup
        entirely), excludes `raw` (two backends observing the same
        real-world event rarely produce byte-identical raw payloads —
        ESF's native struct vs. the polyfill's psutil snapshot describe
        the same process start very differently at the byte level), and
        excludes `timestamp_utc` too — the same real-world event observed
        by two backends with different capture latency (kernel push vs.
        userspace poll) won't share an identical timestamp down to the
        microsecond, and including it would defeat dedup for exactly the
        case this exists to catch. What's left — source/event_type/
        host_id/data — is the actual identity of "is this the same
        event." dedup.py's fingerprint cache is itself time-windowed
        (events are only compared for dedup within a bounded recent
        window), which is where "close enough in time" is enforced
        instead — see that module's docstring.
        """
        stable = {
            "source": self.source,
            "event_type": self.event_type.value,
            "host_id": self.host_id,
            "data": self.data,
        }
        return json.dumps(stable, sort_keys=True, default=str)

    def compute_fingerprint(self) -> str:
        return hashlib.sha256(self.fingerprint_input().encode()).hexdigest()
