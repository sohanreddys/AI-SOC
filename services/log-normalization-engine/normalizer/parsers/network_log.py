"""psutil connection events -> unified schema, source="network"."""

from __future__ import annotations

from typing import Any

from ..base import BaseNormalizer
from ..models import MitreTechnique


class NetworkLogNormalizer(BaseNormalizer):
    category = "network"

    def extract_user(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str | None:
        # psutil's connection tuple carries a pid, not a username — resolving
        # pid -> username would mean this stateless normalizer re-querying
        # the OS process table for an event that may already be historical
        # by the time it's normalized (the owning process may have exited).
        # Left None rather than guessed.
        return None

    def extract_process(self, raw_event: dict[str, Any], data: dict[str, Any]) -> dict[str, Any] | None:
        pid = data.get("pid")
        return {"pid": pid} if pid is not None else None

    def build_description(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str:
        verb = "opened" if raw_event.get("event_type") == "network_connection_open" else "closed"
        local = data.get("local_address") or "?"
        remote = data.get("remote_address") or "?"
        status = data.get("status") or "?"
        pid = data.get("pid")
        return f"Connection {verb}: {local} -> {remote} [{status}] (pid {pid})"

    def map_mitre(self, raw_event: dict[str, Any], data: dict[str, Any]) -> list[MitreTechnique]:
        return self.mitre.for_network(data)
