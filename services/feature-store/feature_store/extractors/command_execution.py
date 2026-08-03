"""command_execution — the command-lines processes were launched with,
distinct from process_frequency's process *names*: `curl` run 50 times
with the same three flags is a different signal than `curl` run once
with a base64-decoded payload piped to it, which distinct-name counting
alone can't distinguish."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register
from ._text import is_suspicious_cmdline


def _has_cmdline(event: dict) -> bool:
    return event.get("event_type") == "process_start" and bool((event.get("data") or {}).get("cmdline"))


def _cmdline_str(event: dict) -> str:
    cmdline = (event.get("data") or {}).get("cmdline") or []
    return " ".join(str(part) for part in cmdline)


register(
    FeatureDefinition(
        name="command.exec_count",
        version=1,
        entity_type=EntityType.HOST,
        group="command_execution",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Commands (process starts with a non-empty cmdline) executed on this host, per window.",
        event_matcher=_has_cmdline,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="command.distinct_commands",
        version=1,
        entity_type=EntityType.HOST,
        group="command_execution",
        aggregation=AggregationType.DISTINCT_COUNT,
        windows=STANDARD_WINDOWS,
        description="Distinct full command-lines seen on this host, per window.",
        event_matcher=_has_cmdline,
        entity_extractor=lambda e: e.get("host_id"),
        value_extractor=_cmdline_str,
    )
)

register(
    FeatureDefinition(
        name="command.suspicious_count",
        version=1,
        entity_type=EntityType.HOST,
        group="command_execution",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Commands matching a disclosed, non-exhaustive suspicious-marker heuristic (see extractors/_text.py).",
        event_matcher=lambda e: _has_cmdline(e) and is_suspicious_cmdline((e.get("data") or {}).get("cmdline")),
        entity_extractor=lambda e: e.get("host_id"),
    )
)
