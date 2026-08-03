"""privilege_escalation — sudo usage, both per host and per user.
Distinguishing successful from failed `sudo` matters in opposite
directions: a spike in `privesc.sudo_failure_count` for one user is a
credential-guessing signal against a specific account, while a spike in
`privesc.sudo_success_count` on one host across several accounts can
indicate a shared/compromised elevation path on that machine."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register
from ._text import extract_user_hint


def _is_sudo_event(event: dict) -> bool:
    return event.get("event_type") == "auth_event" and (event.get("data") or {}).get("process") == "sudo"


def _is_sudo_success(event: dict) -> bool:
    return _is_sudo_event(event) and (event.get("data") or {}).get("result") == "success"


def _is_sudo_failure(event: dict) -> bool:
    return _is_sudo_event(event) and (event.get("data") or {}).get("result") == "failure"


register(
    FeatureDefinition(
        name="privesc.sudo_success_count",
        version=1,
        entity_type=EntityType.HOST,
        group="privilege_escalation",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Successful sudo elevations on this host, per window.",
        event_matcher=_is_sudo_success,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="privesc.sudo_failure_count",
        version=1,
        entity_type=EntityType.HOST,
        group="privilege_escalation",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Failed sudo attempts on this host, per window.",
        event_matcher=_is_sudo_failure,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="privesc.user_sudo_success_count",
        version=1,
        entity_type=EntityType.USER,
        group="privilege_escalation",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Successful sudo elevations attributed to this user identity, per window.",
        event_matcher=lambda e: _is_sudo_success(e) and extract_user_hint((e.get("data") or {}).get("message")) is not None,
        entity_extractor=lambda e: extract_user_hint((e.get("data") or {}).get("message")),
    )
)
