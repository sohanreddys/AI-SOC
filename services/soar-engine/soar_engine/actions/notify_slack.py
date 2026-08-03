"""`notify_slack`: posts to a real Slack incoming webhook. Self-contained
reimplementation of `alert-engine/alert_engine/channels/slack_channel.py`'s
exact pattern (flat `{"text": ...}` payload, no bot token needed, and the
same mrkdwn-escaping defense) -- per this project's per-service isolation
convention, not a cross-service import.

Uses a synchronous `httpx.Client`, not the async client alert-engine
uses, since `BaseAction.execute()` is a synchronous contract here (the
engine calls actions from a plain function, not a coroutine -- see
`engine.py`).

Rollback is `BEST_EFFORT` (see `models.py`): a Slack message can't be
unsent, but posting a correction is real and honest.
"""

from __future__ import annotations

from typing import Any

import httpx

from ..config import slack_webhook_url
from ..models import ActionName, ActionResult, RollbackResult
from .base import BaseAction


def _escape_slack_mrkdwn(text: str) -> str:
    """Copied verbatim from alert-engine's own escaping -- unescaped `&`,
    `<`, `>` in Slack mrkdwn render as real mentions/links; a playbook's
    notification text can embed attacker-influenced detection fields
    (a process or file name)."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _describe_http_error(exc: httpx.HTTPError) -> str:
    response = getattr(exc, "response", None)
    if response is not None:
        return f"HTTP {response.status_code}"
    return f"{type(exc).__name__} (request failed)"


class NotifySlackAction(BaseAction):
    name = ActionName.NOTIFY_SLACK

    def execute(self, params: dict[str, Any], *, simulate: bool) -> ActionResult:
        message = params.get("message")
        if not message:
            return ActionResult(success=False, simulated=simulate, message="missing required param 'message'", reversible=False)
        webhook_url = params.get("webhook_url") or slack_webhook_url()

        if simulate:
            return ActionResult(
                success=True, simulated=True, message=f"[simulated] would post to Slack: {message!r}",
                detail={"configured": bool(webhook_url)}, rollback_token=None, reversible=False,
            )

        if not webhook_url:
            return ActionResult(success=False, simulated=False, message="no Slack webhook URL configured (AISOC_SOAR_SLACK_WEBHOOK_URL)", reversible=False)

        text = _escape_slack_mrkdwn(f"🤖 *AI-SOAR*\n{message}")
        try:
            with httpx.Client(timeout=10.0) as client:
                response = client.post(webhook_url, json={"text": text})
                response.raise_for_status()
        except httpx.HTTPError as exc:
            return ActionResult(success=False, simulated=False, message=_describe_http_error(exc), reversible=False)

        return ActionResult(success=True, simulated=False, message="posted to Slack", detail={"status_code": response.status_code}, rollback_token=None, reversible=False)

    def rollback(self, params: dict[str, Any], rollback_token: dict[str, Any] | None) -> RollbackResult:
        correction = f"⚠️ Correction: the previous SOAR notification (\"{params.get('message', '')}\") was reverted."
        result = self.execute({"message": correction, "webhook_url": params.get("webhook_url")}, simulate=False)
        if not result.success:
            return RollbackResult(success=False, message=f"could not post correction to Slack: {result.message}")
        return RollbackResult(success=True, message="posted correction notice to Slack")
