"""Collector registry.

`main.py` builds collectors by name from `REGISTRY` rather than importing
each class directly. That means adding a tenth telemetry source later is a
two-line change (new module + one registry entry) and never touches the
supervisor or the config loader.
"""

from __future__ import annotations

from ..base_collector import BaseCollector
from .auth_log import AuthLogCollector
from .crash_report import CrashReportCollector
from .file_monitor import FileMonitorCollector
from .network_monitor import NetworkMonitorCollector
from .packet_capture import PacketCaptureCollector
from .process_monitor import ProcessMonitorCollector
from .unified_log import UnifiedLogCollector
from .zeek_collector import ZeekLogCollector

REGISTRY: dict[str, type[BaseCollector]] = {
    "unified_log": UnifiedLogCollector,
    "auth_log": AuthLogCollector,
    "process_monitor": ProcessMonitorCollector,
    "network_monitor": NetworkMonitorCollector,
    "packet_capture": PacketCaptureCollector,
    "zeek": ZeekLogCollector,
    "file_monitor": FileMonitorCollector,
    "crash_report": CrashReportCollector,
}

__all__ = ["REGISTRY"]
