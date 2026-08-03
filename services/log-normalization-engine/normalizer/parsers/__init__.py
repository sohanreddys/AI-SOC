"""Parser registry.

Mirrors the pattern used in the collection engine's `collectors/__init__.py`
on purpose — dispatch is by the Phase 2 `source` string, keyed here rather
than in `engine.py`, so the engine driver never has an if/elif chain that
grows every time a source is added.
"""

from __future__ import annotations

from ..base import BaseNormalizer, GenericNormalizer
from .auth_log import AuthLogNormalizer
from .crash_report import CrashReportNormalizer
from .file_event import FileEventNormalizer
from .network_log import NetworkLogNormalizer
from .process_event import ProcessEventNormalizer
from .system_log import SystemLogNormalizer
from .wireshark import WiresharkNormalizer
from .zeek_log import ZeekLogNormalizer

# Keyed by the `source` field the Phase 2 collection engine writes.
REGISTRY: dict[str, type[BaseNormalizer]] = {
    "macos_unified_log": SystemLogNormalizer,
    "macos_auth_log": AuthLogNormalizer,
    "process_monitor": ProcessEventNormalizer,
    "network_monitor": NetworkLogNormalizer,
    "tshark": WiresharkNormalizer,
    "zeek": ZeekLogNormalizer,
    "file_monitor": FileEventNormalizer,
    "crash_report": CrashReportNormalizer,
}

__all__ = ["REGISTRY", "GenericNormalizer"]
