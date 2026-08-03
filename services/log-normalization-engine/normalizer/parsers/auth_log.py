"""Authentication events -> unified schema, source="authentication"."""

from __future__ import annotations

from typing import Any

from ..base import BaseNormalizer
from ..mitre import extract_user_hint
from ..models import MitreTechnique


class AuthLogNormalizer(BaseNormalizer):
    category = "authentication"

    def extract_user(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str | None:
        return extract_user_hint(data.get("message"))

    def extract_process(self, raw_event: dict[str, Any], data: dict[str, Any]) -> dict[str, Any] | None:
        process = data.get("process")
        return {"name": process} if process else None

    def build_description(self, raw_event: dict[str, Any], data: dict[str, Any]) -> str:
        result = data.get("result", "unknown")
        process = data.get("process") or "unknown process"
        return f"Authentication {result} via {process}"

    def map_mitre(self, raw_event: dict[str, Any], data: dict[str, Any]) -> list[MitreTechnique]:
        return self.mitre.for_auth(data)
