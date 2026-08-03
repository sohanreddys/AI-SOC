# Every channel takes either a single Alert (immediate/escalated delivery)
# or an AlertGroup (batched delivery — see grouping.py) and returns a
# DeliveryResult that's always truthful about what happened: a channel with
# no credentials configured reports `success=False, detail="not
# configured"` rather than pretending to have sent anything, matching the
# graceful-degradation stance used for missing LLM credentials in Phase 5/6.

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Union

import httpx

from ..models import Alert, AlertGroup, DeliveryResult

AlertOrGroup = Union[Alert, AlertGroup]


def describe_http_error(exc: httpx.HTTPError) -> str:
    """A DeliveryResult.detail string safe to write to notifications.jsonl.

    httpx.HTTPStatusError's str() embeds the full request URL, and for
    Slack/Discord incoming webhooks the URL *is* the bearer credential —
    str(exc) on an ordinary delivery failure (a 404, a revoked webhook, a
    momentary 5xx) was writing that live secret into the plaintext audit
    log on every occurrence (see
    docs/ENTERPRISE_SECURITY_REVIEW.md §2.3). Only the status code (never
    the URL, never the raw exception) is surfaced here.
    """
    response = getattr(exc, "response", None)
    if response is not None:
        return f"HTTP {response.status_code}"
    return f"{type(exc).__name__} (request failed)"


class NotificationChannel(ABC):
    name: str

    @property
    @abstractmethod
    def configured(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    async def send(self, item: AlertOrGroup) -> DeliveryResult:
        raise NotImplementedError


def format_message(item: AlertOrGroup) -> tuple[str, str]:
    if isinstance(item, AlertGroup):
        if item.count == 1:
            return _alert_title(item.alerts[0]), _alert_body(item.alerts[0])
        title = f"{item.count} alerts on {item.key} (max severity: {item.max_severity})"
        shown = item.alerts[-5:]
        lines = [f"- [{a.severity}] {a.title}" for a in shown]
        body = "\n".join(lines)
        if item.count > len(shown):
            body += f"\n… and {item.count - len(shown)} more"
        return title, body
    return _alert_title(item), _alert_body(item)


def _alert_title(alert: Alert) -> str:
    return alert.title


def _alert_body(alert: Alert) -> str:
    parts = [alert.description or alert.title]
    if alert.host:
        parts.append(f"host: {alert.host}")
    parts.append(f"severity: {alert.severity}")
    parts.append(f"source: {alert.source}")
    return "\n".join(parts)


def to_payload_dict(item: AlertOrGroup) -> dict:
    if isinstance(item, AlertGroup):
        return {
            "type": "alert_group",
            "group_id": item.group_id,
            "key": item.key,
            "count": item.count,
            "max_severity": item.max_severity,
            "first_seen": item.first_seen,
            "last_seen": item.last_seen,
            "alerts": [_alert_dict(a) for a in item.alerts],
        }
    return {"type": "alert", **_alert_dict(item)}


def _alert_dict(alert: Alert) -> dict:
    return {
        "alert_id": alert.alert_id,
        "source": alert.source,
        "severity": alert.severity,
        "host": alert.host,
        "category": alert.category,
        "title": alert.title,
        "description": alert.description,
        "occurred_at": alert.occurred_at,
    }
