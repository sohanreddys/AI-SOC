"""user_activity — session and process activity attributed to a user
identity.

Real constraint, disclosed rather than glossed over: the collector
event envelope this service consumes has no structured "acting user"
field on most sources (see `_text.py`'s docstring) — `process_monitor`/
`process_exec` is the one exception (`data.username`, a real `psutil`-
sourced field), everything else needs the same best-effort
`extract_user_hint()` regex `log-normalization-engine` already uses.
Both paths are wired here rather than only the reliable one, since
"the process-level features only cover the process source" would be a
worse, silently-partial feature store than one that's honest about
which of its features come from a hard field vs. a text heuristic.
"""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register
from ._text import extract_user_hint


def _is_process_start(event: dict) -> bool:
    return event.get("event_type") == "process_start"


def _username_from_process(event: dict) -> str | None:
    return (event.get("data") or {}).get("username")


def _is_login_session_open(event: dict) -> bool:
    return event.get("event_type") == "login_session_open"


def _user_from_message(event: dict) -> str | None:
    return extract_user_hint((event.get("data") or {}).get("message"))


register(
    FeatureDefinition(
        name="user.process_exec_count",
        version=1,
        entity_type=EntityType.USER,
        group="user_activity",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Processes this user started, per window.",
        event_matcher=lambda e: _is_process_start(e) and _username_from_process(e) is not None,
        entity_extractor=_username_from_process,
    )
)

register(
    FeatureDefinition(
        name="user.session_open_count",
        version=1,
        entity_type=EntityType.USER,
        group="user_activity",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Login sessions opened by this user, per window.",
        event_matcher=lambda e: _is_login_session_open(e) and _user_from_message(e) is not None,
        entity_extractor=_user_from_message,
    )
)

register(
    FeatureDefinition(
        name="user.distinct_hosts_active",
        version=1,
        entity_type=EntityType.USER,
        group="user_activity",
        aggregation=AggregationType.DISTINCT_COUNT,
        windows=STANDARD_WINDOWS,
        description="Distinct hosts this user has been active on, per window -- lateral-movement signal.",
        event_matcher=lambda e: _is_process_start(e) and _username_from_process(e) is not None,
        entity_extractor=_username_from_process,
        value_extractor=lambda e: e.get("host_id"),
    )
)
