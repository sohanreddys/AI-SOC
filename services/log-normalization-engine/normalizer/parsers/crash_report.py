"""Crash reports -> unified schema, source="system".

Design decision — crash reports are categorized as "system," not given a
ninth category of their own: the assignment's schema asks for seven source
categories (system, network, zeek, wireshark, authentication, process,
file). A crash report is fundamentally a system-level diagnostic event —
grouping it under "system" keeps the unified schema's `source` field
matching exactly what was specified, while `event_type` ("crash_report")
still lets any downstream consumer filter crashes out specifically without
needing an eighth top-level category.
"""

from __future__ import annotations

from typing import Any

from ..base import BaseNormalizer
from ..models import MitreTechnique


class CrashReportNormalizer(BaseNormalizer):
    category = "system"

    def extract_user(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str | None:
        return None  # Not captured in the crash report header fields we parse.

    def extract_process(self, raw_event: dict[str, Any], data: dict[str, Any]) -> dict[str, Any] | None:
        process = data.get("process")
        if not process:
            return None
        return {"name": process, "exe": data.get("path")}

    def build_description(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str:
        process = data.get("process") or "unknown process"
        exception = data.get("exception_type") or "unknown exception"
        thread = data.get("crashed_thread") or "?"
        return f"Process '{process}' crashed ({exception}), crashed thread {thread}"

    def map_mitre(self, raw_event: dict[str, Any], data: dict[str, Any]) -> list[MitreTechnique]:
        return self.mitre.for_crash(data)
