"""Feature engineering: one normalized event -> contributions toward
zero or more entities' current behavioral window. A single
`process_start` event, for instance, contributes to the acting HOST, the
USER who ran it, the PROCESS identity, the APPLICATION it belongs to, and
the DEVICE it ran on, all at once — real UEBA feature engineering treats
one event as evidence about several entities simultaneously, not one.

Design decision — tumbling per-entity windows (not feature-store's
sliding windows): `WindowAggregator` mirrors `ai-engine/ai_engine/
features.py`'s own `HostWindowAggregator` (this project's real,
established precedent for entity-keyed windowed feature emission) rather
than importing it, since this file needs the same shape for six entity
types feature-store and ai-engine only ever apply to one (host).

Design decision — three feature kinds, not a generic aggregation DSL:
`SUM` (a plain running total), `DISTINCT` (count of a per-window set's
size), and `RATIO` (a derived value computed once at window close from
two other counters, e.g. `off_hours_ratio = off_hours_count /
total_event_count`). This covers every feature this module actually
needs; a fully generic aggregation-expression language would be
speculative generality for six entity types this module fully enumerates
itself.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .field_resolver import event_epoch, event_hour, extract_structured, is_off_hours, split_host_port
from .models import EntityType, FeatureVector

# --------------------------------------------------------------------------
# Feature schemas -- the complete, named feature list per entity type.
# --------------------------------------------------------------------------

FEATURE_SCHEMAS: dict[EntityType, tuple[str, ...]] = {
    EntityType.USER: (
        "login_count", "login_failure_count", "process_exec_count", "privesc_attempt_count",
        "distinct_hosts_accessed", "distinct_processes_run", "off_hours_event_count",
        "total_event_count", "off_hours_ratio",
    ),
    EntityType.DEVICE: (
        "login_count", "logoff_count", "usb_event_count", "distinct_users_on_device",
        "off_hours_event_count", "total_event_count", "off_hours_ratio",
    ),
    EntityType.HOST: (
        "process_exec_count", "distinct_process_names", "network_connection_count",
        "distinct_remote_endpoints", "file_write_count", "persistence_write_count",
        "command_exec_count", "dns_query_count",
    ),
    EntityType.PROCESS: (
        "exec_count", "distinct_hosts", "distinct_parent_processes", "distinct_users",
        "network_connection_count", "distinct_dst_ports", "cmdline_length_sum", "cmdline_length_count",
    ),
    EntityType.APPLICATION: (
        "exec_count", "distinct_hosts", "distinct_process_names", "network_connection_count", "file_write_count",
    ),
    EntityType.NETWORK_DESTINATION: (
        "connection_count", "distinct_source_hosts", "distinct_source_users", "distinct_dst_ports",
        "off_hours_event_count", "total_event_count", "off_hours_ratio",
    ),
}

# name -> (numerator_counter, denominator_counter), applied once at window close.
RATIO_SPECS: dict[EntityType, dict[str, tuple[str, str]]] = {
    EntityType.USER: {"off_hours_ratio": ("off_hours_event_count", "total_event_count")},
    EntityType.DEVICE: {"off_hours_ratio": ("off_hours_event_count", "total_event_count")},
    EntityType.NETWORK_DESTINATION: {"off_hours_ratio": ("off_hours_event_count", "total_event_count")},
}

_PERSISTENCE_MARKERS = ("LaunchAgents", "LaunchDaemons", "StartupItems")
_SUDO_MARKERS = ("sudo", "su ")


@dataclass(slots=True)
class Contribution:
    entity_type: EntityType
    entity_id: str
    counters: dict[str, float] = field(default_factory=dict)
    set_additions: dict[str, str] = field(default_factory=dict)


def _app_bundle_for(exe: str | None) -> str | None:
    """Derives an APPLICATION identity from an executable path: the
    `.app` bundle name when the path is under one (the real macOS
    convention this project's own collectors already observe -- see
    `endpoint-telemetry-framework`'s process collectors), else `None`
    (caller falls back to the raw process name -- see
    `extract_contributions`)."""
    if not exe:
        return None
    marker = ".app/"
    idx = exe.find(marker)
    if idx == -1:
        return None
    bundle_path = exe[: idx + len(marker) - 1]  # up to and including ".app"
    return bundle_path.rsplit("/", 1)[-1]


def extract_contributions(event: dict) -> list[Contribution]:
    """Pure function: one event -> a list of per-entity deltas. Never
    raises on malformed input, matching every other event-driven
    feature/detection module in this project's own established
    contract."""
    contributions: list[Contribution] = []
    source = event.get("source", "")
    event_type = event.get("event_type", "")
    host = event.get("host")
    user = event.get("user")
    process = event.get("process") or {}
    description = event.get("description") or ""
    structured = extract_structured(event)
    hour = event_hour(event)
    off_hours = is_off_hours(hour)

    proc_name = (process.get("name") or "").strip().lower() or None
    proc_exe = process.get("exe")
    cmdline_raw = process.get("cmdline")
    cmdline = " ".join(str(c) for c in cmdline_raw) if isinstance(cmdline_raw, list) else str(cmdline_raw or "")

    is_login_event = event_type in ("login", "session_open", "authentication_success") or (
        source == "authentication" and "success" in event_type
    )
    is_login_failure = event_type in ("login_failed", "authentication_failure") or (
        source == "authentication" and "fail" in event_type
    )
    is_logoff_event = event_type in ("logoff", "session_close")
    is_process_start = event_type == "process_start"
    is_network_open = event_type in ("connection_open", "network_connection")
    is_file_write = event_type in ("file_created", "file_modified", "file_write")
    is_dns_query = source == "dns" or event_type == "dns_query"
    is_usb_event = event_type in ("usb_attach", "usb_detach") or source == "usb"
    is_privesc_attempt = any(marker in cmdline.lower() for marker in _SUDO_MARKERS) or event_type == "privilege_escalation"
    is_persistence_write = is_file_write and any(marker in (description + str(structured)) for marker in _PERSISTENCE_MARKERS)

    # -- HOST: what does this machine normally run --
    if host:
        host_counters: dict[str, float] = {}
        host_sets: dict[str, str] = {}
        if is_process_start:
            host_counters["process_exec_count"] = 1.0
            if proc_name:
                host_sets["distinct_process_names"] = proc_name
        if is_network_open:
            host_counters["network_connection_count"] = 1.0
            remote = structured.get("remote_address") or structured.get("dst_ip")
            if remote:
                host_sets["distinct_remote_endpoints"] = str(remote)
        if is_file_write:
            host_counters["file_write_count"] = 1.0
            if is_persistence_write:
                host_counters["persistence_write_count"] = 1.0
        if event_type == "command_exec" or (source == "process" and cmdline):
            host_counters["command_exec_count"] = 1.0
        if is_dns_query:
            host_counters["dns_query_count"] = 1.0
        if host_counters or host_sets:
            contributions.append(Contribution(EntityType.HOST, host, host_counters, host_sets))

    # -- DEVICE: how/when is this machine accessed (same key as HOST) --
    if host:
        device_counters: dict[str, float] = {"total_event_count": 1.0}
        device_sets: dict[str, str] = {}
        if off_hours:
            device_counters["off_hours_event_count"] = 1.0
        if is_login_event:
            device_counters["login_count"] = 1.0
        if is_logoff_event:
            device_counters["logoff_count"] = 1.0
        if is_usb_event:
            device_counters["usb_event_count"] = 1.0
        if user:
            device_sets["distinct_users_on_device"] = user
        contributions.append(Contribution(EntityType.DEVICE, host, device_counters, device_sets))

    # -- USER: is this account behaving normally --
    if user:
        user_counters: dict[str, float] = {"total_event_count": 1.0}
        user_sets: dict[str, str] = {}
        if off_hours:
            user_counters["off_hours_event_count"] = 1.0
        if is_login_event:
            user_counters["login_count"] = 1.0
        if is_login_failure:
            user_counters["login_failure_count"] = 1.0
        if is_process_start:
            user_counters["process_exec_count"] = 1.0
            if proc_name:
                user_sets["distinct_processes_run"] = proc_name
        if is_privesc_attempt:
            user_counters["privesc_attempt_count"] = 1.0
        if host:
            user_sets["distinct_hosts_accessed"] = host
        contributions.append(Contribution(EntityType.USER, user, user_counters, user_sets))

    # -- PROCESS: is this binary behaving normally, fleet-wide --
    if proc_name and is_process_start:
        process_counters: dict[str, float] = {"exec_count": 1.0}
        process_sets: dict[str, str] = {}
        if host:
            process_sets["distinct_hosts"] = host
        if user:
            process_sets["distinct_users"] = user
        ppid = process.get("ppid")
        if ppid is not None:
            process_sets["distinct_parent_processes"] = str(ppid)
        if cmdline:
            process_counters["cmdline_length_sum"] = float(len(cmdline))
            process_counters["cmdline_length_count"] = 1.0
        contributions.append(Contribution(EntityType.PROCESS, proc_name, process_counters, process_sets))
    if proc_name and is_network_open:
        dst_port = structured.get("dst_port")
        if dst_port is None:
            _, dst_port = split_host_port(structured.get("remote_address"))
        process_counters = {"network_connection_count": 1.0}
        process_sets = {}
        if dst_port is not None:
            process_sets["distinct_dst_ports"] = str(dst_port)
        contributions.append(Contribution(EntityType.PROCESS, proc_name, process_counters, process_sets))

    # -- APPLICATION: is this app's overall footprint normal --
    app_id = _app_bundle_for(proc_exe) or proc_name
    if app_id and is_process_start:
        app_counters: dict[str, float] = {"exec_count": 1.0}
        app_sets: dict[str, str] = {}
        if host:
            app_sets["distinct_hosts"] = host
        if proc_name:
            app_sets["distinct_process_names"] = proc_name
        contributions.append(Contribution(EntityType.APPLICATION, app_id, app_counters, app_sets))
    if app_id and is_network_open:
        contributions.append(Contribution(EntityType.APPLICATION, app_id, {"network_connection_count": 1.0}, {}))
    if app_id and is_file_write:
        contributions.append(Contribution(EntityType.APPLICATION, app_id, {"file_write_count": 1.0}, {}))

    # -- NETWORK_DESTINATION: who normally talks to this remote endpoint --
    if is_network_open:
        remote = structured.get("remote_address") or structured.get("dst_ip")
        dst_host, dst_port = split_host_port(remote) if remote and ":" in str(remote) else (remote, structured.get("dst_port"))
        if dst_host:
            dest_counters: dict[str, float] = {"connection_count": 1.0, "total_event_count": 1.0}
            dest_sets: dict[str, str] = {}
            if off_hours:
                dest_counters["off_hours_event_count"] = 1.0
            if host:
                dest_sets["distinct_source_hosts"] = host
            if user:
                dest_sets["distinct_source_users"] = user
            if dst_port is not None:
                dest_sets["distinct_dst_ports"] = str(dst_port)
            contributions.append(Contribution(EntityType.NETWORK_DESTINATION, str(dst_host), dest_counters, dest_sets))

    return contributions
