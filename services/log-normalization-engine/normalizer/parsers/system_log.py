"""macOS Unified Logs -> unified schema, source="system"."""

from __future__ import annotations

from typing import Any

from ..base import BaseNormalizer
from ..mitre import extract_user_hint
from ..models import MitreTechnique

_MAX_MESSAGE_CHARS = 200


class SystemLogNormalizer(BaseNormalizer):
    category = "system"

    def extract_user(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str | None:
        # Unified Logging's ndjson records don't carry a structured "acting
        # user" field for most subsystems; a message-text heuristic is the
        # best available signal (see mitre.extract_user_hint's docstring).
        return extract_user_hint(data.get("message"))

    def extract_process(self, raw_event: dict[str, Any], data: dict[str, Any]) -> dict[str, Any] | None:
        process = data.get("process")
        pid = data.get("pid")
        if not process and not pid:
            return None
        return {"name": process, "pid": pid}

    def build_description(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str:
        subsystem = data.get("subsystem") or "unknown-subsystem"
        message = (data.get("message") or "").strip()
        if len(message) > _MAX_MESSAGE_CHARS:
            message = message[:_MAX_MESSAGE_CHARS] + "..."
        return f"[{subsystem}] {message or 'no message'}"

    def map_mitre(self, raw_event: dict[str, Any], data: dict[str, Any]) -> list[MitreTechnique]:
        return self.mitre.for_system(data)
