"""Process start/stop events -> unified schema, source="process"."""

from __future__ import annotations

from typing import Any

from ..base import BaseNormalizer
from ..models import MitreTechnique


class ProcessEventNormalizer(BaseNormalizer):
    category = "process"

    def extract_user(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str | None:
        return data.get("username")

    def extract_process(self, raw_event: dict[str, Any], data: dict[str, Any]) -> dict[str, Any] | None:
        return {
            "name": data.get("name"),
            "pid": data.get("pid"),
            "ppid": data.get("ppid"),
            "exe": data.get("exe"),
            "cmdline": data.get("cmdline"),
        }

    def build_description(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str:
        verb = "started" if raw_event.get("event_type") == "process_start" else "stopped"
        name = data.get("name") or "unknown"
        pid = data.get("pid")
        user = data.get("username") or "unknown user"
        return f"Process '{name}' (pid {pid}) {verb}, owned by {user}"

    def map_mitre(self, raw_event: dict[str, Any], data: dict[str, Any]) -> list[MitreTechnique]:
        # Only worth pattern-matching on start — a process_stop event has
        # nothing new to say about intent that its matching start didn't.
        if raw_event.get("event_type") != "process_start":
            return []
        return self.mitre.for_process(data)
