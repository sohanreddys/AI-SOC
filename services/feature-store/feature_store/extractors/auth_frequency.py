"""auth_frequency — authentication attempt volume, both per host (any
account, useful for detecting a host under brute-force from multiple
identities) and per user (a specific account being brute-forced across
possibly many hosts). Reuses `auth_log`'s already-hardened result
classification (`data.result` in {"success","failure","unknown"} -- see
`agents/log-collection-engine/engine/collectors/auth_log.py` and
`docs/ENTERPRISE_SECURITY_REVIEW.md` §2.1 on why that predicate has no
free-text forgery surface) rather than re-deriving success/failure from
the message text itself."""

from __future__ import annotations

from ..models import AggregationType, EntityType, FeatureDefinition, STANDARD_WINDOWS
from ..registry import register
from ._text import extract_user_hint


def _is_auth_event(event: dict) -> bool:
    return event.get("event_type") == "auth_event"


def _is_failure(event: dict) -> bool:
    return _is_auth_event(event) and (event.get("data") or {}).get("result") == "failure"


def _is_success(event: dict) -> bool:
    return _is_auth_event(event) and (event.get("data") or {}).get("result") == "success"


def _user_from_auth(event: dict) -> str | None:
    return extract_user_hint((event.get("data") or {}).get("message"))


register(
    FeatureDefinition(
        name="auth.attempt_count",
        version=1,
        entity_type=EntityType.HOST,
        group="auth_frequency",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Authentication attempts (any result) seen on this host, per window.",
        event_matcher=_is_auth_event,
        entity_extractor=lambda e: e.get("host_id"),
    )
)

register(
    FeatureDefinition(
        name="auth.failed_login_count",
        version=1,
        entity_type=EntityType.USER,
        group="auth_frequency",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Failed logins for this user identity, per window -- the core brute-force signal.",
        event_matcher=lambda e: _is_failure(e) and _user_from_auth(e) is not None,
        entity_extractor=_user_from_auth,
    )
)

register(
    FeatureDefinition(
        name="auth.success_count",
        version=1,
        entity_type=EntityType.USER,
        group="auth_frequency",
        aggregation=AggregationType.COUNT,
        windows=STANDARD_WINDOWS,
        description="Successful logins for this user identity, per window.",
        event_matcher=lambda e: _is_success(e) and _user_from_auth(e) is not None,
        entity_extractor=_user_from_auth,
    )
)
