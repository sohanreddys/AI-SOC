"""tshark packet summaries -> unified schema, source="wireshark"."""

from __future__ import annotations

from typing import Any

from ..base import BaseNormalizer
from ..models import MitreTechnique


class WiresharkNormalizer(BaseNormalizer):
    category = "wireshark"

    def extract_user(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str | None:
        # A packet on the wire has no OS-level user context at all —
        # attribution to a process/user is exactly what network_log.py
        # (psutil) is for; wireshark/tshark sees only what crosses the NIC.
        return None

    def extract_process(self, raw_event: dict[str, Any], data: dict[str, Any]) -> dict[str, Any] | None:
        return None

    def build_description(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str:
        proto = data.get("protocol") or "?"
        src = f"{data.get('src_ip') or '?'}:{data.get('src_port') or '?'}"
        dst = f"{data.get('dst_ip') or '?'}:{data.get('dst_port') or '?'}"
        length = data.get("frame_len")
        return f"{proto} packet {src} -> {dst} ({length} bytes)"

    def map_mitre(self, raw_event: dict[str, Any], data: dict[str, Any]) -> list[MitreTechnique]:
        return self.mitre.for_wireshark(data)
