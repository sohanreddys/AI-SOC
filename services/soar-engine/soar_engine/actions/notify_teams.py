"""`notify_teams`: posts to a real Microsoft Teams incoming webhook.

Design decision — a real `MessageCard` payload, not the generic
structured-JSON shape `alert-engine/alert_engine/channels/webhook_channel.py`
uses for its "any receiver" escape hatch: Teams incoming webhooks
specifically expect Office 365 Connector's documented `MessageCard`
schema (`@type`, `@context`, `summary`, `themeColor`, `title`, `text`)
to render as a readable card. Posting arbitrary JSON (the generic
webhook shape) would still be *accepted* by the endpoint but rendered
as raw, unreadable text in the channel -- the whole point of a
dedicated Teams action instead of just pointing the generic webhook
action at a Teams URL.
"""

from __future__ import annotations

from typing import Any

import httpx

from ..config import teams_webhook_url
from ..models import ActionName, ActionResult, RollbackResult
from .base import BaseAction

_THEME_COLOR = "D6472F"  # a muted red, matching this project's severity.high tone


def _describe_http_error(exc: httpx.HTTPError) -> str:
    response = getattr(exc, "response", None)
    if response is not None:
        return f"HTTP {response.status_code}"
    return f"{type(exc).__name__} (request failed)"


class NotifyTeamsAction(BaseAction):
    name = ActionName.NOTIFY_TEAMS

    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        message = params.get("message")
        if not message:
            return ActionResult(success=False, simulated=simulate, message="missing required param 'message'", reversible=False)
        webhook_url = params.get("webhook_url") or teams_webhook_url()

        if simulate:
            return ActionResult(
                success=True, simulated=True, message=f"[simulated] would post to Teams: {message!r}",
                detail={"configured": bool(webhook_url)}, rollback_token=None, reversible=False,
            )

        if not webhook_url:
            return ActionResult(success=False, simulated=False, message="no Teams webhook URL configured (AISOC_SOAR_TEAMS_WEBHOOK_URL)", reversible=False)

        card = {
            "@type": "MessageCard", "@context": "http://schema.org/extensions",
            "summary": "AI-SOAR notification", "themeColor": _THEME_COLOR,
            "title": "AI-SOAR", "text": message,
        }
        try:
            with httpx.Client(timeout=10.0) as client:
                response = client.post(webhook_url, json=card)
                response.raise_for_status()
        except httpx.HTTPError as exc:
            return ActionResult(success=False, simulated=False, message=_describe_http_error(exc), reversible=False)

        return ActionResult(success=True, simulated=False, message="posted to Teams", detail={"status_code": response.status_code}, rollback_token=None, reversible=False)

    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        correction = f"Correction: the previous SOAR notification (\"{params.get('message', '')}\") was reverted."
        result = self.execute({"message": correction, "webhook_url": params.get("webhook_url")}, simulate=False)
        if not result.success:
            return RollbackResult(success=False, message=f"could not post correction to Teams: {result.message}")
        return RollbackResult(success=True, message="posted correction notice to Teams")
