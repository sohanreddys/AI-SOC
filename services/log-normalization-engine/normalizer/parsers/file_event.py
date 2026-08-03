"""Filesystem events -> unified schema, source="file"."""

from __future__ import annotations

from typing import Any

from ..base import BaseNormalizer
from ..models import MitreTechnique

_VERB_BY_EVENT_TYPE = {
    "file_created": "created",
    "file_modified": "modified",
    "file_deleted": "deleted",
    "file_moved": "moved",
}


class FileEventNormalizer(BaseNormalizer):
    category = "file"

    def extract_user(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str | None:
        # The Phase 2 file_monitor collector doesn't stat() the file for an
        # owner (see its docstring — FSEvents callbacks don't hand that over
        # for free, and stat-ing on every event would add syscalls to a path
        # meant to stay push-based and cheap). Left None, not guessed.
        return None

    def extract_process(self, raw_event: dict[str, Any], data: dict[str, Any]) -> dict[str, Any] | None:
        return None

    def build_description(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str:
        verb = _VERB_BY_EVENT_TYPE.get(raw_event.get("event_type"), "changed")
        path = data.get("path") or "unknown path"
        return f"File {verb}: {path}"

    def map_mitre(self, raw_event: dict[str, Any], data: dict[str, Any]) -> list[MitreTechnique]:
        return self.mitre.for_file(data)
